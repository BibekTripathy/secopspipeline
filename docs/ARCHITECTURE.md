# SecOpsPipeline architecture

## The property everything else serves

A client-side hook is advice. `git push --no-verify` skips it, and so does any
push from CI, a web editor or a machine that never ran `make hooks`.

This gateway is not advice. It sits **in the push path**:

- developers hold write access to the gateway, and nothing else
- only the gateway holds a credential for the real remote
- there is no second route to the remote, so there is nothing to skip

Everything below exists to preserve that property.

## Push lifecycle

```
1.  POST /acme/api.git/git-receive-pack        internal/transport/githttp
      authenticate the PAT, check the push scope, validate the repo name,
      then reject any repo not listed under `repos:` (404) before disk work

2.  ensure the upstream mirror exists          internal/quarantine
      a persistent bare mirror of the real remote; it is refreshed on the
      preceding info/refs (bounded by upstream.fetch_timeout, at most once
      per upstream.fetch_min_interval), not here, so the refs the client
      was shown are the refs it pushes against

3.  begin a quarantine repo                    internal/quarantine
      a fresh bare repo borrowing the mirror's objects via alternates,
      so setup is O(1) in repository size

4.  install the pre-receive hook               internal/hook
      a two-line shim that execs this binary in hook mode

5.  exec git receive-pack --stateless-rpc      internal/gateway
      the request body goes in, the response comes out; git owns the wire

6.  the hook calls back over a unix socket     internal/hook
      "<old> <new> <ref>" lines, one per updated ref

7.  describe the push                          internal/gitutil
      new commits (old..new), the net changed files (a new ref is diffed
      against its merge-base with existing refs), and every blob the push
      introduces, so secrets in intermediate commits are scanned

8.  run every scanner in parallel              internal/scanner
      bounded worker pool, deterministic result order

9.  evaluate the policy                        internal/policy
      every rule against every finding; strictest verdict wins

10. record the verdict                         internal/audit, internal/sarif
      hash-chained log entry, plus a SARIF report per push;
      fails closed: if the audit entry cannot be written, the push is rejected

11. answer the hook                            internal/gateway
      exit 0 releases, exit 1 rejects; git prints our findings

12. forward a released push                    internal/gateway, internal/upstream
      gateway's own deploy key, never a force push; queued in the outbox
      first, runs on a context detached from the request, bounded by
      upstream.forward_timeout; each ref is audited as `forwarded`,
      `forward_failed` or `forward_abandoned`
```

### Forwarding happens after the developer is told

git reports success as soon as `receive-pack` returns, which is before the
push reaches the upstream. That is a deliberate tradeoff: holding the
developer's connection open for the upstream round trip would couple their
push latency, and their disconnects, to a remote we do not control. The cost
is that **the developer sees success before delivery**. The mitigation is
that delivery is detached from the request (a disconnect cannot cancel it)
and every outcome is visible: an audit entry per ref, and
`secops_forward_total{result}` in the metrics.

### The forward outbox

Detaching the context stops a disconnect losing a push, but a failed forward
would still delete the quarantine repo, and the push with it. So a released
push goes through an outbox (`pending_forwards` in `gateway.db`):

1. The row is written **before** the first attempt: push id, repo, quarantine
   path, the ref updates, attempt count, next attempt time.
2. All refs landed: the row is deleted, then the quarantine repo.
3. Any ref failed: the row and the quarantine repo are kept, `attempts` goes
   up, and `next_attempt_at` is set with exponential backoff (30s doubling to
   a one hour cap). A background retrier (`upstream.forward_retry_interval`)
   resumes due rows, including ones left over from before a restart. Refs
   that already landed are remembered and not sent again.
4. The row goes **dead** (and is never deleted automatically) when the
   upstream rejects a non-fast-forward update, when
   `upstream.forward_max_attempts` is spent, or when its quarantine repo or
   upstream is gone. The gateway never force-pushes: history upstream has
   moved on from is a human decision.
5. If the row cannot be written the push is still attempted once, and a
   failure then keeps the quarantine repo instead of deleting the only copy.
6. A crash can also strand a quarantine repo that no row refers to. At startup
   `gateway serve` sweeps those (`quarantine.Manager.Sweep`), keeping every
   directory referenced by a pending or approved hold or by any outbox row,
   pending or dead (see `store.QuarantineRefs`). See "Startup sweep" in
   operations.md.

**Approved held pushes use the same outbox.** `Reviewer.Approve` does not push
on its own. In one database transaction it claims the hold (`pending` ->
`approved`), inserts the push's `pending_forwards` row and appends the
`approved` audit entry, then commits; so an approved hold always has its row,
and an audit failure rolls back both. The first delivery attempt then runs
through `Outbox.Attempt` on a context detached from the caller (plus
`upstream.forward_timeout`), exactly like a released push, so an HTTP client
that disconnects cannot cancel it. `forwarded` / `forward_failed` are
separate audit entries from `approved`; failures are retried by the
background retrier and `gateway retry`. `Approve` therefore reports
"queued", not "forwarded". The row is keyed by the hold id, and enqueueing an
existing id is a no-op (`pending_forwards.push_id` is the primary key), which
is what makes approving twice harmless: the second call returns
`ErrAlreadyApproved` and writes nothing.

A multi-ref push is stored as one hold per ref (`id`, `id-1`, ...) sharing one
quarantine directory, and each approved hold gets its own one-ref row. The
directory is removed only when no pending hold and no outbox row still point
at it (`store.QuarantineInUse`), by whichever of reject, expiry or delivery
finishes last.

Order is preserved per `(repo, ref)`: a newer push to a ref waits while an
older pending push to the same ref exists, so a ref never moves backwards.
Rows are leased (`claimed_until`) before an attempt, so a retrier and an
operator running a retry by hand cannot push the same row twice.

## Why git enforces the verdict

The gateway could parse pkt-lines itself, extract the ref commands, scan, and
then synthesise a `report-status` rejection. It does not, for three reasons:

1. **Correctness.** `sideband-64k`, `report-status-v2`, shallow pushes, push
   options and atomic pushes are all protocol surface we would have to get
   right. A bug there corrupts a push. Letting git speak the protocol means
   our worst failure is a rejected push, never a damaged one.
2. **Terminal output for free.** A pre-receive hook's stderr is relayed to the
   developer's terminal by git itself, over the sideband. We get native
   `remote:` output and a correct non-zero exit without doing anything.
3. **Failing closed.** If the gateway crashes, the hook cannot reach it, and
   the hook rejects. A gateway that fails open would be bypassable by
   crashing it.

## Package map

| Package | Responsibility |
|---|---|
| `cmd/gateway` | CLI: `serve`, `scan`, `user`, `token`, `audit`, `policy`, `review`, `hook` |
| `internal/transport/githttp` | smart-HTTP, Basic auth, repo-name validation |
| `internal/gateway` | the orchestrator, the terminal renderer and the `Reviewer` (approve, reject, expire) |
| `internal/dashboard` | the reviewer dashboard backend: sessions, CSRF, headers, JSON API, response guard |
| `web` | the dashboard's React source (`src/`) and its committed build (`dist/`), embedded in the binary |
| `internal/quarantine` | mirrors and per-push bare repos |
| `internal/hook` | pre-receive protocol, hook mode, socket server |
| `internal/gitutil` | git plumbing: new commits, changed files, pushed blobs, batched blob reads |
| `internal/scanner` | plugin interface and worker pool |
| `internal/scanner/secrets` | patterns, entropy, verification interface and reason codes, `Mask` |
| `internal/verify` | credential verification engine and providers (github, slack, aws) |
| `internal/scanner/deps` | OSV-backed dependency scanning, Go/npm/PyPI |
| `internal/scanner/signature` | commit signature checking |
| `internal/scanner/iac` | Dockerfile, Actions, Terraform, Kubernetes rules |
| `internal/policy` | YAML rules → release / block / hold, per-repo sets |
| `internal/finding` | the one result type every scanner emits |
| `internal/auth` | PATs, scopes, expiry, revocation, passwords |
| `internal/store` | SQLite: users, tokens, held pushes |
| `internal/audit` | hash-chained append-only verdict log |
| `internal/sarif` | SARIF 2.1.0 reports |
| `internal/upstream` | forwarding a released push |
| `internal/config` | configuration file and derived paths |
| `internal/baseline` | accepted findings, with reasons and expiry |
| `internal/metrics` | Prometheus exposition |
| `internal/globmatch` | path globbing with `**`, shared by policy and baseline |

## Adding a scanner

One method, one registration:

```go
type Scanner interface {
    Name() string
    Scan(ctx context.Context, t *scanner.Target) ([]finding.Finding, error)
}
```

A scanner returns **findings, never verdicts**. Deciding what a finding means
belongs to the policy engine, so the same scanner can block in one repo and
merely warn in another. The pool stamps `finding.Scanner` centrally, so a
plugin cannot mislabel itself to dodge a policy rule.

Register it in `cmd/gateway/serve.go`:

```go
Scanners: scanner.NewRegistry(
    gateway.NewSecretsScanner(verifier),
    signature.New(cfg.Scan.RequireSignedCommits),
    yours.New(...),
),
```

## Authentication

Git over HTTP can only send a username/password pair, so the git-facing
credential is a personal access token in the Basic auth header — the same
design GitHub and GitLab use.

PATs are stored as SHA-256 digests. A PAT is 256 bits of generated entropy,
so a slow KDF defends against nothing and would add ~100ms of CPU to every
push. User passwords, for a password login the dashboard does not use (it takes PATs), use bcrypt
at cost 12, because those are human-chosen.

### Token scopes

A token carries one or more scopes, set with `-scopes` at issue time:

- `push` forwards commits through the gateway.
- `review` uses the reviewer dashboard: viewing held pushes and the audit log,
  approving and rejecting. It is required for the dashboard and grants nothing
  on the git path, so a review token cannot push.
- `admin` manages users and tokens, and implies every other scope.
- `approve` is reserved and currently unenforced: no code path checks it, so
  granting it has no effect. Release of held pushes is decided by `review`
  (dashboard) and by the local `gateway review -approve` command.

`gateway token -issue` refuses an unknown scope name, so a typo such as
`reveiw` fails instead of issuing a token with no useful scope.

### Per-token repository allowlists

A token may carry a list of repositories it can push to (`-repos` at issue
time): exact names such as `acme/api`, or globs such as `acme/*`. `*` does not
cross `/`. It is stored in the `repos` column of `tokens` and surfaced as
`auth.Identity.Repos` / `Identity.CanAccess`. An **empty list means every
configured repository**, so tokens issued before the column existed (the
migration leaves them empty) keep working.

The check runs in the transport, in this order: authenticate, push scope,
repository configured, token allowlist, then limits and receive-pack. A token
that may not reach a repository gets exactly the same `404` as a repository
the gateway does not have, for both `info/refs` and `git-receive-pack`, so a
restricted token cannot use the difference to discover which repositories
exist. `gateway token -issue` refuses a pattern that matches no configured
repository, and warns on stderr when a push, approve or review token is
issued without `-repos`. A future release may make `-repos` mandatory.

Held pushes are released by `gateway review -approve -as <user>`, a local
operator command that does not present a token, so the allowlist is not
applied there.

An OIDC provider can be added later to mint PATs on web login. Nothing on the
git path changes when it is.

## Threat model

**Defended:**

- a developer bypassing client-side hooks (`--no-verify`, fresh clone, CI)
- a secret reaching the real remote, where it must be treated as compromised
  even after a force-push
- a scanner crash being used as a bypass (`fail_closed`)
- tampering with the record of a past verdict (hash-chained audit log). On its
  own the chain catches an edit in the middle of the log. It does not catch
  tail truncation or a full rewrite with recomputed hashes, because both leave a
  chain that verifies ([what the chain does not protect
  against](operations.md#what-the-hash-chain-does-not-protect-against)).
- truncating or rewriting the log, at or before the latest published anchor.
  The gateway publishes the head of the log (entry count, hash, time) every
  `audit.anchor_interval`, and `gateway audit -verify -anchors` finds any
  truncation, rewrite or deletion of entries up to the latest anchor
  ([Anchoring](operations.md#anchoring)).
- a crafted repository name escaping the quarantine root (validated to at
  most two identifier segments)
- the scanner itself leaking the secret it found (redaction everywhere)

**Not defended, and deliberately so:**

- a developer with direct write access to the real remote. That is a
  deployment mistake the gateway cannot detect; the remote must be locked
  down to the gateway's deploy key.
- a malicious gateway operator. They hold the deploy key.
- a secret that no scanner recognises. Detection is best-effort, which is why
  the red-team corpus and a published detection rate matter more than a claim
  of completeness.
- history rewriting upstream. The gateway never force-pushes, but it cannot
  stop someone who can.
- a rewrite of entries after the latest anchor. Until the next anchor is
  published (up to `audit.anchor_interval`; with `0s` there are no anchors at
  all), those entries can be dropped or rewritten with recomputed hashes
  undetected.
- an attacker who can also rewrite the anchor store. Anchors are only as safe
  as the place the gateway's logs are shipped to.
- anchors from before a demo reset. A reset restarts the chain, so they
  describe a chain that no longer exists and never match the new one.

**The public demo shows this.** Its audit page (`/demo/audit`, see [the demo
guide](demo.md#tamper-with-the-audit-log)) lets a visitor edit a copy of the log
in memory and run the real verifier on it: a single edit is caught by the
chain, while an edit with every later hash recomputed verifies and is caught
only by an anchor, and only when an anchor covers it. The demo reads the anchors
from the gateway process's own record of what it published
(`audit.RecordingSink`), which keeps the page self-contained. That is a
demonstration, not a substitute for checking the shipped log with `gateway
audit -verify -anchors`, which is the check that does not trust the gateway
process.

## Reviewer dashboard

A single-page app and JSON API (`internal/dashboard`, `web/`) for reviewing
held pushes, served by `gateway serve`. It decides holds through the same
`gateway.Reviewer` as `gateway review`, built over the serve process's audit
log and outbox, so there is one decision path and one audit writer.

**Embedded build.** `web/dist` is committed and embedded with `embed.FS`, so
`go build` needs no Node toolchain. CI rebuilds it and fails if the committed
build differs (`git diff --exit-code -- dist`, plus a check for untracked
output).

### Trust boundary and threat model

- **Where it listens.** On the admin listener only, never the git listener.
  It is mounted only when `admin_listen` is loopback, or `dashboard.allow_remote`
  is set; otherwise `serve` logs why and starts without it. The gateway does
  not terminate TLS, so remote use means a TLS proxy in front and
  `dashboard.origin` set to its public URL.
- **Authentication.** A PAT with the `review` scope (or `admin`) is posted once
  and exchanged for a server-side session; the cookie holds only a random id
  (`HttpOnly`, `SameSite=Strict`, and `Secure` with the `__Host-` prefix under
  TLS or an `https://` origin). The PAT is not kept. On **every request** the
  token is re-checked in the store, so revocation, a disabled user or a removed
  scope ends the session at once, and the token's repository allowlist is
  refreshed from it. A repository outside the allowlist is a `404`, the same as
  an unknown one. If the store cannot answer, the request fails closed (`503`)
  without destroying the session.
- **CSRF.** Every state-changing request needs an `X-CSRF-Token` header
  (constant-time compared to the session's token, readable only by the app
  through `/api/session`) **and** a same-origin `Origin` header; a missing
  `Origin` is refused. Login has no session yet, so it skips the token but
  still needs the `Origin` check and a JSON body. `SameSite=Strict` is the
  third layer.
- **Content Security Policy.** Every response, API and error pages included,
  carries:

  ```
  default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self';
  connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
  ```

  plus `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `X-Frame-Options: DENY` and `Cross-Origin-Opener-Policy: same-origin`. There
  is no `unsafe-inline`: the build has no inline script or style, which is what
  keeps an XSS bug from being exploitable. `/api/` responses are `no-store`.
- **Redaction is server-side only.** The browser is never trusted to hide
  anything. Findings use `FindingSummary`, the terminal's own text (masked
  excerpt, never raw content). A commit subject a finding points at is
  withheld. List endpoints (`/api/holds`, `/api/audit`) scan each item with the
  push path's secrets rules and replace only an item that contains a credential
  with a marker (`withheld: true`, the rule ids, and only server-generated
  fields), so one bad row does not hide the rest. A **whole-response guard**
  remains as a backstop: every `/api/` response is buffered and scanned, and a
  hit becomes a fixed `500` that logs rule ids and the route, never the match.
- **Notes are scanned before they are recorded.** A decision's note is
  validated (required, at most 2000 characters, no credential) before anything
  is written, because the audit log is permanent. The note is never logged.
- **Fail-closed audit.** Approve and Reject claim the hold (`UPDATE ... WHERE
  state = 'pending'`) in a database transaction, insert the outbox row for an
  approval in it, append the audit entry while it is open, and commit only if
  the append succeeded. If the audit log cannot be written the hold stays
  pending and nothing is forwarded (`503`). An already-resolved hold writes no
  second entry, so two concurrent approvals have one winner. One edge remains:
  if the commit itself fails after the append, the log says decided while the
  row is pending; it is logged loudly.
- **Audit readers see a snapshot.** `Verify`, `Walk`, `VerifyAnchors` and the
  dashboard's audit page open the log on their own descriptor, take a shared
  `flock` (the lock writers take exclusively), record size and mtime, release
  it, and read only up to that offset. The log is append-only, so those bytes
  cannot change, and a read during an append no longer reports a healthy log as
  broken. A torn final line already present at snapshot time, and tampering
  inside the snapshot, are still errors. `ReadSnapshot` returns a private copy
  of those same bytes (refusing a log over a size cap without reading it), and
  `VerifyBytes`, `WalkBytes` and `VerifyAnchorsBytes` run the same verifier code
  over such a copy. The public demo's audit page uses them to verify a copy it
  has edited in memory (`audit.Rewrite`) without ever writing the real log.
- **What is stored raw, and where.** The store and the quarantine repository
  keep the raw ref, because forwarding an approved push needs it. The audit
  log, the process logs, stored forward errors, the CLI and the dashboard carry
  only the masked form (`secrets.Mask` through `gateway.DisplayRef`,
  `DisplayAuthor` and `DisplayError`). Audit entries written before masking
  existed cannot be rewritten (the log is hash-chained); the dashboard shows
  them as withheld.

**Not defended.** Anyone on the gateway host can reach a loopback dashboard,
and a holder of a valid review token is trusted with what that token allows. There is no login rate limiting, so token guessing is limited only by
the PAT's 256 bits of entropy. Session state is in memory, and the verdict
counts on the overview page start from process start.

## Held pushes and git's own quarantine

`receive-pack` has a quarantine of its own. Since git 2.11 incoming objects
land in a temporary store named by `GIT_QUARANTINE_PATH`, and are migrated
into the repository only once the pre-receive hook passes. Two consequences
shaped this design:

1. **The gateway cannot see the pushed objects without being told where they
   are.** It runs as a separate process, so `gitutil.Repo` carries the object
   directories and the hook relays them from its environment. Without that,
   every plumbing command fails with `bad object` on exactly the commits
   being scanned.
2. **A rejected push's objects are discarded.** Correct for a block, fatal for
   a hold — a hold must reject at the git level so the developer does not
   believe the push succeeded, but the objects a reviewer needs would go with
   it. The gateway copies them into its own quarantine while the hook is
   still blocked, then anchors a `refs/held/<id>/...` ref so a later `gc`
   cannot reclaim them.

## Concurrency

Three places are concurrent and are what `make race` exists for:

- `scanner.Registry.Run` — a bounded pool, one goroutine per plugin, results
  written to distinct slice indices so no lock is needed on the results
- `hook.Server` — one goroutine per callback, drained on `Close`
- `Gateway.inflight` — a mutex-guarded map handing push context from the HTTP
  handler to the hook callback, which only knows a push id
- `metrics.Registry` — observed from every scan path and read by `/metrics`
- `gitutil.BlobReader` — safe but serialising: one pipe whose request and
  response order must match, so parallel plugins contend there. Still far
  cheaper than a process spawn each.

## Known gaps

See [ROADMAP.md](ROADMAP.md). The ones that matter most for correctness:

- credential verification covers GitHub, Slack and AWS only, and is off by
  default; other credential types are never checked
- the reviewer dashboard has no expire button, no login rate limiting and
  counts verdicts only since process start; ref deletions are rejected
- advisories carrying neither a curated rating nor a CVSS vector fall back
  to Medium severity
