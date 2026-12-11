# Using the gateway

For developers pushing through it, and for whoever reviews held pushes.

- [Pushing](#pushing)
- [What a rejection looks like](#what-a-rejection-looks-like)
- [Checking before you push](#checking-before-you-push)
- [Reviewing held pushes](#reviewing-held-pushes)
- [Reviewer dashboard](#reviewer-dashboard)
- [CLI reference](#cli-reference)

---

## Pushing

Add the gateway as a remote and push to it:

```sh
git remote add gateway http://token:sqg_YOURTOKEN@gateway.internal:8080/acme/api.git
git push gateway main
```

The username is ignored; the token goes in the password field. That is the
same shape GitHub and GitLab use, and it is all git can send over HTTP.

To avoid the token in your remote URL, use a credential helper:

```sh
git remote add gateway http://gateway.internal:8080/acme/api.git
git config credential.helper store   # or osxkeychain, libsecret, ...
```

Git will prompt once and remember it.

A clean push behaves exactly like a normal one — same output, same timing,
plus single-digit milliseconds of scanning.

### `429 Too Many Requests` on push

After many failed attempts from one address with a wrong, expired or revoked
token, the gateway makes that address wait before it will look at another
token: it answers `429` with a `Retry-After` header (seconds) and does not
check the token at all while the wait lasts. The wait starts at one second and
doubles with each further failure, up to 15 minutes, once an address has used
up its free attempts (20 by default). Wait for `Retry-After`, then fix the
token (a stale one in a credential helper is the usual cause). A valid token
is never counted against you, and git's first request, which carries no
credentials, is not counted either. This is not the same as the per-user push
rate limit, which also answers `429`. Operators tune it with
[`limits.auth_failures`](configuration.md#git-credential-backoff).

### Getting a token

An operator issues it:

```sh
gateway token -user alice -issue laptop -scopes push
```

The token is printed **once**. Only its SHA-256 digest is stored, so nobody —
including the operator — can show it to you again. If you lose it, have it
revoked and get a new one.

Scopes: `push` forwards commits; `review` signs in to the
[reviewer dashboard](#reviewer-dashboard); `approve` is reserved and
currently enforced nowhere; `admin` implies every scope. An unknown scope name
is refused at issue time, so a typo such as `reveiw` is an error rather than a
token that does nothing.

#### Restricting a token to some repositories

```sh
gateway token -user alice -issue laptop -scopes push -repos acme/api,acme/web-*
```

`-repos` takes exact names or globs (`*` does not cross `/`, so `acme/*` does
not cover `acme/team/x`). Each pattern must match at least one repository in
the config's `repos:`; otherwise issuing is refused, so a typo cannot produce
a token that silently pushes nowhere.

Without `-repos` the token can reach **every configured repository**, and
issuing a push or approve token this way prints a warning to stderr. Pass
`-repos` to restrict it. A future release may require `-repos`.

Pushing to a repository outside the token's list fails with the same
`404 repository "..." is not configured on this gateway` as a repository that
does not exist, so the token cannot be used to discover repository names.
`gateway token -list` shows each token's repos, or `all`.

---

## What a rejection looks like

```
remote:
remote:   commit quarantine gateway
remote:   --------------------------------------------------------
remote:   repo     acme/api
remote:   push     3adacafc974f035c
remote:   verdict  BLOCKED -> nothing was pushed
remote:
remote:   1 finding(s):
remote:
remote:     critical aws-access-key-id            config.go:12
remote:              AWS access key id committed [AKIA************MPLE]
remote:
remote:   why:
remote:     - rule "any-verified-secret" -> block (1 finding(s))
remote:
remote:   Your commits were never forwarded. Remove the findings above and push
remote:   again. If a credential was real, rotate it: it exists in your local
remote:   history even though it did not reach the remote.
remote:
! [remote rejected] main -> main (pre-receive hook declined)
```

Three things worth noticing:

- **The secret is redacted.** A tool that reports a leak must not be a second
  leak, so the raw value never appears in your terminal, the SARIF report or
  the audit log.
- **It names the rule that blocked you**, so you can tell whether to fix the
  code or argue with the policy.
- **It says to rotate.** Even though the credential never reached the remote,
  it is in your local history and in your shell's memory of that commit.

### The three verdicts

| Verdict | What you see | What happens upstream |
|---|---|---|
| `release` | push succeeds | forwarded with the gateway's deploy key |
| `block` | push rejected, findings shown | nothing forwarded |
| `hold` | push rejected, "awaiting review" | nothing yet; objects kept for a reviewer |

A `hold` deliberately rejects at the git level. A held push must not look
successful — if it did, you would move on believing your commits had landed.

### Fixing a blocked push

Remove the finding and push again. If it was in the commit you just made:

```sh
git add config.go
git commit --amend --no-edit
git push gateway main
```

If it is further back, the commit has to be rewritten — `git rebase -i` or
`git filter-repo`. The gateway scans **only the new commits** a push
introduces (`old..new`), so history already upstream will not block you; only
what you are adding now.

---

## Checking before you push

```sh
gateway scan .                          # same rules a push would get
gateway scan -policy policy.yaml internal/
gateway scan -baseline base.yaml .      # honour accepted findings
gateway scan -sarif out.json .          # machine-readable output
gateway scan -quiet .                   # just the verdict line
gateway scan -deps .                    # also check dependencies against OSV
gateway scan -fail-on hold .            # a hold fails too, not only a block
```

It exits non-zero on a `block` verdict, so it works as a pre-commit hook or a
CI step with no extra glue. A `hold` verdict exits 0 unless you pass
`-fail-on hold` (see the table below). The exit status is the same with
`-quiet` and `-sarif`:

```sh
# .git/hooks/pre-commit
#!/bin/sh
exec gateway scan -quiet .
```

This reads the filesystem rather than a git repository, so it covers the
secrets and IaC scanners but not commit signatures (which need commits).

Dependencies are checked only with `-deps`, because that needs a network call:
every `package-lock.json`, `go.mod` and `requirements.txt` under the scanned
paths (not inside `node_modules`, `vendor`, `.git` or `bin`) is sent to the
OSV API. The policy's `dependencies:` size limit and `on_skip` apply, findings
go through the same policy and baseline as the others, and a failed OSV query
is a scanner error, so `fail_closed` decides the verdict instead of the check
silently passing.

| Flag | Default | Meaning |
|---|---|---|
| `-fail-on` | `block` | verdict that makes the scan exit non-zero: `block`, or `hold` (hold and block both fail). Any other value is a usage error |
| `-deps` | off | also check dependency manifests against OSV |
| `-osv-endpoint` | `https://api.osv.dev` | OSV API to query; point it at a mirror when air-gapped, or at a stub in tests |
| `-osv-timeout` | scanner default (30s) | bound on the OSV query |

Without `-deps` nothing touches the network.

---

## Reviewing held pushes

A `hold` parks the push for a human. An operator resolves it from the command
line, or a reviewer from the [dashboard](#reviewer-dashboard):

```sh
gateway review -list
```

```
ID                REPO      REF              ACTOR  FINDINGS  WAITING
3adacafc974f035c  acme/api  refs/heads/main  bob    2         14m
```

```sh
gateway review -show 3adacafc974f035c
```

```
push     3adacafc974f035c
repo     acme/api
ref      refs/heads/main
commits  a1b2c3d4..e5f6a7b8
actor    bob
state    pending
waiting  14m

2 finding(s):

  medium    aws-access-key-id            config.go:12
            AWS access key id committed [AKIA************MPLE]
  high      terraform-open-ingress       infra/main.tf:23
            security group allows ingress from the whole internet;
            restrict cidr_blocks to the networks that need access

why it was held:
  - rule "unverified-secret-needs-review" -> hold (1 finding(s))
  - rule "risky-infrastructure-change" -> hold (1 finding(s))

approve with:  gateway review -approve 3adacafc974f035c -as <you> -note "<why>"
reject with:   gateway review -reject  3adacafc974f035c -as <you> -note "<why>"
expire with:   gateway review -expire-id 3adacafc974f035c -as <you> -note "<why>"
```

```sh
gateway review -approve   3adacafc974f035c -as alice -note "accepted, rotating Friday"
gateway review -reject    3adacafc974f035c -as alice -note "rotate the key first"
gateway review -expire-id 3adacafc974f035c -as alice -note "branch deleted, nobody will retry"
```

> **Breaking change: `-note` is now required** with `-approve`, `-reject` and
> `-expire-id`.
> A decision with no reason is worth little in an audit trail. Without a note
> (or with a blank one) the command fails before it opens anything, and so does
> any other front end, since the rule lives in the reviewer itself. Automatic
> expiry (`hold_expiry`, `-expire <age>`) needs no note.

The note goes into the audit log permanently and is shown on the dashboard, so
the same rules apply on the CLI and in the dashboard. It is refused, with
nothing recorded (no audit entry, no state change, no forwarding), when it is:

- blank (after trimming surrounding whitespace);
- longer than 2000 characters;
- carrying a credential: the note is scanned with the secrets scanner's
  patterns, and the error names the rule and the masked excerpt (for example
  `aws-access-key-id: AKIA************MPLE`). Remove the credential and run the
  command again. The note is never sent to a verifier.

`-approve` prints `approved <id>; queued for forwarding (state: forwarded)` or
`(state: pending retry)`. Approval means the push is **queued**; the first
delivery attempt is made immediately, and if the upstream is unreachable it is
retried by the running gateway or by `gateway retry` (see
[operations](operations.md#forward-outbox)). Approving a push that is already
approved is harmless: it prints `push <id> was already approved; it is
queued/forwarded`, writes nothing to the audit log and queues nothing. A
rejected or expired push cannot be approved and gives an error.

Six properties that matter:

- **Approval forwards the exact objects that were scanned**, not a re-push the
  developer might have changed in between. Delivery goes through the same
  outbox as a released push, and its outcome is audited as separate
  `forwarded` / `forward_failed` entries after `approved`.
- **`-as` is required.** An unattributable approval is worth very little in an
  audit log. The decision is appended to the hash chain under your username,
  with your note and the channel you used (`via: cli`).
- **The decision is recorded or it does not happen.** The audit entry is
  written before the decision is committed. If the audit log cannot be written
  you get an error saying the decision was not recorded and nothing changed;
  the push stays pending and nothing is forwarded. Fix the log's storage and
  run the command again.
- **Resolution is conditional on the push still being pending**, so two
  reviewers cannot both believe they decided it. A second approve is the
  "already approved" no-op above; a second reject (or approve after reject) is
  an error.
- **It works after a restart.** The reviewer talks to the database, disk and
  upstream directly, not to the running gateway process.

Rejecting discards the push and reclaims its quarantine repository. The
developer is not notified automatically — tell them.

### Expiry

Held pushes nobody looks at keep a bare repository on disk forever, so the
gateway expires them on a schedule (`hold_expiry`, default 7 days). To run it
by hand:

```sh
gateway review -expire 168h
```

Expiry by age needs no note. It is audited too (actor `system`). If the audit
log cannot be written the holds stay pending, `gateway serve` logs an error and
the next check retries.

To give up on **one** held push now, without approving or rejecting it, name it:

```sh
gateway review -expire-id 3adacafc974f035c -as alice -note "branch deleted, nobody will retry"
```

This is a human decision like approve and reject, so `-as` and `-note` are
required and the note rules above apply (not blank, at most 2000 characters,
no credentials). Nothing is forwarded and the quarantine copy is deleted. The
audit entry, under your username and `via: cli`, is written before the state
changes, so a decision the log cannot record does not happen and the hold
stays pending. Expiring a push that is already expired is a harmless no-op
(`push <id> was already expired; nothing was forwarded`); a push that was approved or rejected cannot
be expired and gives an error. The dashboard has the same action (the
**Expire** button, see below).

---

## Reviewer dashboard

A browser front end for the same reviewing the CLI does: see what is held, read
the findings, approve, reject or expire with a note, and browse the audit log. It calls
the same `Reviewer` code as `gateway review`, so a decision made in the
dashboard is audited and forwarded exactly like one made on the command line;
its audit entry says `via: dashboard token <id>` instead of `via: cli`.

<!-- screenshot: dashboard held pushes list (docs/images/dashboard-holds.png) -->

<!-- screenshot: dashboard held-push detail (docs/images/dashboard-hold.png) -->

### Enabling it

It is configured by the [`dashboard:` block](configuration.md#dashboard). The
code default is `enabled: true`; the example configs ship the block commented
out. It is served by `gateway serve` on the **admin listener**
(`admin_listen`, `127.0.0.1:9090` by default), never on the push listener:

```
http://127.0.0.1:9090/dashboard/
```

Because the login takes a personal access token, the dashboard **refuses to
mount** when `admin_listen` is not a loopback address (`127.0.0.0/8`, `::1` or
`localhost`) unless `dashboard.allow_remote: true`. An empty host (`:9090`) or
`0.0.0.0` listens on every interface and counts as non-loopback. When it is
enabled but refused, `gateway serve` logs a warning saying why and how to
change it, and the rest of the admin endpoints keep working. The Docker image
binds `admin_listen` to `0.0.0.0`, so the dashboard is off there until you set
`allow_remote: true` (put TLS in front first and set `dashboard.origin`).
With `admin_listen` empty there is no admin listener and no dashboard.

To reach a loopback dashboard on a remote host, use an SSH tunnel
(`ssh -L 9090:127.0.0.1:9090 gateway-host`) or a TLS reverse proxy.

### Getting a review token

The dashboard needs a token with the `review` scope (`admin` also works, as it
implies every scope):

```sh
gateway token -user alice -issue dashboard -scopes review -repos acme/api
```

The token is printed once. A review token cannot push. `-repos` limits which
repositories the reviewer can see: holds and audit entries for other
repositories are hidden, and asking for such a hold by id gets the same `404`
as an unknown id. Without `-repos` the token reaches every configured
repository, and issuing it prints a warning.

### Logging in

Open `/dashboard/` and paste the token. It is sent once, to `POST
/api/session`, and exchanged for a server-side session: the browser keeps only
an `HttpOnly`, `SameSite=Strict` cookie holding a random session id (the token
is not stored in the browser, the session or the logs). Over TLS, or when
`dashboard.origin` is an `https://` URL (a TLS-terminating proxy in front), the
cookie is `Secure` and named with the `__Host-` prefix; on plain HTTP, such as
loopback, it has no prefix, because browsers refuse `__Host-` cookies there.

- A session lasts `dashboard.session_ttl` (default `8h`). Sessions live in
  memory, so restarting the gateway logs everyone out.
- The token is **re-checked on every request**. Revoking it
  (`gateway token -revoke <id>`, even from another process), the token's own
  expiry, disabling the user or removing its `review` scope ends the session
  on its next request, not at the session's expiry: that request gets `401` and
  the session cookie is cleared, so the reviewer has to log in again.
- A wrong, expired or revoked token gets `401`; a valid token without the
  `review` scope gets `403`.
- **Too many failed logins get `429`.** Failed logins are counted per client
  address. After a few (5 by default) the address must wait before it can try
  again, with the wait doubling per further failure up to 15 minutes, and the
  login page says "Too many sign-in attempts. Try again in N seconds." The
  gateway does not look at the token while you wait, so a correct token typed
  too early is refused too; wait for the time shown (it is also in the
  `Retry-After` header) and try again. If many reviewers are refused at once,
  the gateway-wide cap on failures per minute has been reached: wait a minute
  and tell the operator, since that pattern can mean someone is guessing
  tokens. A successful login does not clear earlier failures, and failed
  logins are logged and counted in metrics, never in the audit log. Settings:
  [`dashboard.login_limit`](configuration.md#login-rate-limiting).
- The login request must come from the dashboard's own origin; see
  `dashboard.origin` if a proxy changes the scheme or host.

### The pages

| Page | Shows |
|---|---|
| **Overview** | verdict counts (released, blocked, held) and review decisions (approved, rejected, expired) for the last 24 hours, the last 7 days and all time, counted from the audit log, plus the number of holds pending review and forwards still pending delivery |
| **Held pushes** | pending holds, newest first: repository, ref, pusher, age, worst severity and finding count |
| **Hold detail** | the push (repository, ref, revisions, pusher, state, expiry), its commits, the findings with the same text as the terminal (masked excerpts only), why it was held, and the approve, reject and expire controls |
| **Audit log** | the hash-chained log, newest first, with the chain verification result (entries checked, ok or the error) |

#### Overview counts

The Overview is counted from the audit log, not from counters in memory, so
the numbers survive a restart and include decisions made with `gateway review`
on the command line.

- Each push is counted once, by its strictest ref verdict (released, blocked
  or held), however many refs it updated.
- Each review decision is counted once (approved, rejected or expired).
- Windows: the last 24 hours and the last 7 days (both accurate to the minute),
  and all time. Buttons labelled "24 hours", "7 days" and "All time" switch
  between them; the page opens on 24 hours. A line above the buttons gives the
  time of the first audit entry, where "all time" starts ("The audit log is
  empty." when there is none).
- If the audit log fails verification, the page shows a warning ("The audit
  log failed verification. These counts cover only the entries before the
  break; run `gateway audit -verify`.") and the counts cover only the entries
  before the break (see [operations](operations.md#audit-log)).
- Under "Needs attention", holds awaiting review and approved pushes awaiting
  forwarding are still read from the database, so they are current rather than
  windowed.

`GET /api/overview` returns:

```json
{
  "since": "2026-12-01T09:14:03Z",
  "windows": {
    "24h": {"released": 12, "blocked": 1, "held": 2, "approved": 1, "rejected": 0, "expired": 0},
    "7d":  {"released": 80, "blocked": 6, "held": 9, "approved": 5, "rejected": 2, "expired": 1},
    "all": {"released": 240, "blocked": 21, "held": 30, "approved": 17, "rejected": 8, "expired": 4}
  },
  "audit_intact": true,
  "held_pending": 2,
  "forward_pending": 0,
  "released": 240,
  "blocked": 21,
  "held": 30
}
```

- `since` is the time of the first audit entry, or `null` when the log is
  empty.
- `windows` holds `24h`, `7d` and `all`, each with `released`, `blocked`,
  `held`, `approved`, `rejected` and `expired`.
- `audit_intact` is `false` when the log fails verification; the counts then
  cover only the entries before the break.
- `held_pending` and `forward_pending` come from the database, not the audit
  log.
- The top-level `released`, `blocked` and `held` are the all-time figures
  (the same as `windows.all`), kept for clients written before the windows
  existed.

### Approving, rejecting and expiring

On a pending hold, type a note and choose **Approve**, **Reject** or
**Expire**; a
confirmation step shows your note before anything is sent. The note rules are
those of the CLI (see [Reviewing held pushes](#reviewing-held-pushes)):
**required, at most 2000 characters, and refused if it contains a credential**.
A refused note gets `400` with the reason, and nothing is recorded.

- **Approve says "queued", not "forwarded".** Approval commits the decision
  and queues the push for delivery; the push may still be waiting for its
  first attempt or for a retry if the upstream is down (see
  [operations](operations.md#forward-outbox)). The audit log records the
  delivery as a separate `forwarded` or `forward_failed` entry.
- **Approving is idempotent.** Approving a hold that is already approved
  (queued or forwarded) is a no-op: no audit entry, no second forward.
- A hold that is already rejected or expired cannot be approved, and a hold
  already resolved cannot be rejected; both answer `409`.
- If the audit log cannot be written the answer is `503` and nothing
  changed: the hold stays pending and nothing is forwarded.
- **Expire gives up on a push without deciding it.** Nothing is forwarded and
  the quarantine copy is deleted; the confirmation step says so. It is the same
  action as `gateway review -expire-id`, audited under your username with
  `via: dashboard token <id>`, and it needs the same note. Expiring a hold that
  is already expired is a no-op (`200`); one that was approved or rejected
  answers `409`. The API route is `POST /api/holds/{id}/expire`.
- Automatic expiry by age still runs (`hold_expiry`), and
  `gateway review -expire <age>` is the manual way to run it.

### When something is withheld

The dashboard never shows a raw credential. Everything it sends is masked at
the source, and every API response is also scanned with the secrets scanner's
rules before it leaves the server. What a reviewer sees when that finds a
credential:

- **A commit message that a finding points at** is not shown; the commit
  appears with "message withheld: it contains a finding".
- **A row in the holds list or the audit log** whose text matches a
  credential rule is replaced by a marker: "Withheld: this entry contained a
  credential (rule ...)". It keeps only server-generated fields (for holds the
  id and creation time; for audit entries the time, push id, verdict, finding
  count, attempt and hash), and the rest of the list is shown as normal. Audit
  entries written before refs were masked can never be rewritten, because the
  log is hash-chained, so this is how those appear; withheld entries still
  count toward the chain check.
- **Any other response** that would contain a credential (the hold detail, for
  example) is replaced by a fixed `500` ("response withheld: it would have
  contained a credential"), and the server logs only the rule ids and the
  route.

A withheld item means the stored text itself matched a credential rule, so
treat it like any other finding: rotate what leaked. The raw ref name of a
push is kept only in the store and the quarantine repository (see
[scanners](scanners.md#ref-names-identities-and-tags)).

---

## CLI reference

| Command | Purpose |
|---|---|
| `gateway serve -config <file>` | run the push gateway |
| `gateway scan [paths]` | scan local files with the same rules a push gets |
| `gateway user -create <name> [-email <addr>]` | create a user |
| `gateway token -user <name> -issue <label> -scopes push[,review,approve,admin] [-repos acme/api,acme/*] [-ttl 720h]` | issue a token |
| `gateway token -user <name> -list` | list a user's tokens and their state |
| `gateway token -revoke <token-id>` | revoke a token |
| `gateway review -list` | list pushes awaiting review |
| `gateway review -show <id>` | show one held push in full |
| `gateway review -approve <id> -as <user> -note <why>` | approve and queue for forwarding (`-note` required; repeating it is a no-op) |
| `gateway review -reject <id> -as <user> -note <why>` | reject; nothing forwarded (`-note` required) |
| `gateway review -expire-id <id> -as <user> -note <why>` | expire one held push now; nothing forwarded (`-note` required; repeating it is a no-op) |
| `gateway review -expire <duration>` | expire pending pushes older than this (no note) |
| `gateway retry [-push <id>] [-all]` | retry released pushes the upstream has not accepted yet |
| `gateway policy -check <file>` | validate a policy file |
| `gateway audit -verify` | verify the audit hash chain |
| `gateway audit -verify -anchors <file>` | also check the log against published audit anchors (detects truncation and rewrites) |
| `gateway hook pre-receive` | internal; git invokes this inside a quarantine repo |

Every subcommand takes `-config`, defaulting to
`configs/gateway.example.yaml`. Run `gateway <command> -h` for its flags.

---

## See also

- [Configuration](configuration.md) — every setting
- [Policy and baselines](policy.md) — deciding what findings mean
- [Scanners](scanners.md) — what each one detects
- [Architecture](ARCHITECTURE.md) — how a push actually flows through it
