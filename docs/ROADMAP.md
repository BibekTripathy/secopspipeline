# Roadmap

What is done, what is not, and the gaps a reader should know about. The
MVP was scoped at two to three weeks of work; the stretch goals come after it.

## Done

- [x] Smart-HTTP transport with Basic auth and push scopes
- [x] Quarantine repos seeded from a persistent upstream mirror
- [x] Pre-receive hook callback over a unix socket, failing closed
- [x] Scanner plugin interface and bounded parallel worker pool
- [x] Secrets scanner: provider patterns + Shannon entropy, with redaction
- [x] Commit signature scanner
- [x] YAML policy engine: release / block / hold, `fail_closed`
- [x] Hash-chained append-only audit log, with `audit -verify`
- [x] SARIF 2.1.0 reports, byte-deterministic
- [x] PAT auth: scopes, expiry, revocation; SQLite store
- [x] Terminal output: findings, reasons, next steps
- [x] Admin CLI: `user`, `token`, `audit`, `policy`
- [x] Forward every updated ref, not just the tip
- [x] End-to-end tests: real `git push` against a running gateway
- [x] Red-team corpus and a published [detection report](detection-report.md)
      (`make redteam`): a main corpus that gates CI, look-alikes for the
      false positive count, and a frontier of shapes the scanner misses,
      reported rather than enforced
- [x] Scan-time benchmark vs push size (`make bench`), plus the two
      optimisations it paid for: a batched `git cat-file` reader and a
      literal prefilter ahead of the regex layer (18-21x)
- [x] Dependency scanner: OSV batch client with an advisory cache, and
      parsers for `go.mod`, `requirements.txt` and `package-lock.json`
- [x] Per-repo policy files, loaded and validated at startup
- [x] Hold-for-approval: persisted held pushes, `gateway review` to list,
      inspect, approve, reject and expire them
- [x] IaC scanner: Dockerfile, GitHub Actions, Terraform, Kubernetes
- [x] Baselines: reviewable accepted findings, with required reasons and
      expiry dates
- [x] Prometheus metrics and `/healthz` + `/readyz` on a separate listener
- [x] CVSS v3 base scores computed from the vector
- [x] On-disk advisory cache that survives a restart
- [x] Container image, CI, and a release pipeline with an image smoke test
- [x] `gateway scan` for local files, used to gate this repository itself
- [x] Reviewer web dashboard: session login with a `review` token scope,
      held pushes, hold detail, approve/reject with a required note, audit log
      browser, server-side redaction
- [x] Review notes: required, at most 2000 characters, refused if they contain
      a credential; a decision commits only if its audit entry was appended
- [x] The secrets scanner covers ref names, author and committer identities
      and annotated tags, masked wherever recorded or shown
- [x] Audit readers take a locked snapshot, so a read during an append cannot
      report a healthy log as broken
- [x] Real client address behind a reverse proxy (`server.trusted_proxies`,
      `server.client_ip_header`): headers are believed only from a trusted
      peer, and the address feeds rate limits and logs
- [x] Rate limiting of failed dashboard logins (`dashboard.login_limit`) and
      of failed git credentials (`limits.auth_failures`): per-address
      exponential backoff, bounded memory, an optional all-clients cap
- [x] Expire a single held push, from the CLI (`gateway review -expire-id`)
      and the dashboard, with a required note and an audit entry
- [x] Dashboard overview counted from the audit log, with 24-hour, 7-day and
      all-time windows, so it survives restarts and includes CLI decisions
- [x] Dashboard sessions re-check their token on every request, so revoking
      it, its expiry or disabling the user ends the session at once
- [x] Public demo mode (`demo.enabled`, see [the demo guide](demo.md)): a
      separate instance where anyone can push without a token to repos marked
      `demo: true`, on `refs/heads/try/*` only, under per-visitor and global
      caps. It refuses to start unless a set of safety rails hold (local
      upstreams inside `data_dir`, no credential verification, loopback admin
      listener, no upstream keys). Visitors are logged and audited by a salted
      hash, never an address. Public server-rendered pages (held pushes,
      upstream, the audit chain) need no JavaScript; the landing page adds a read-only live feed
      of verdicts through one script. The audit page (`/demo/audit`) shows the
      latest entries as linked blocks and lets a visitor tamper with an
      in-memory copy of the log, checked by the real verifier and, for a
      rewrite with recomputed hashes, by the anchors the gateway published.
      Everything is wiped on a schedule
      (UTC multiples of `reset_interval`) or with `gateway demo reset`, and
      the audit chain restarts. Deployment files are in `deploy/demo/`. The
      hosted instance at secopspipeline.bibektripathy.com is live (v0.3.0,
      behind Cloudflare Tunnel).
- [x] Nine more secrets rules: Azure Storage keys, npm, PyPI, Vault, Twilio
      API keys and auth tokens, SendGrid, and Slack and Discord webhooks, with
      fixed severities (high for keys, medium for webhooks)
- [x] The generic-assignment rule skips token-type URNs, plain URLs and
      repeated-character placeholders, guarded by corpus cases for URLs that
      do carry credentials
- [x] The self-scan fails on a hold as well as a block
      (`gateway scan -fail-on hold`)

## MVP remaining

The MVP is an HTTP smart-git proxy, a quarantine repo, secrets and
dependency scanners, a YAML policy file, release and block verdicts, and
terminal output. All of it is now in place.


## Stretch goals

Roughly in the order they pay off:

- [x] **Credential verification**: read-only checks for GitHub (`/user`),
      Slack (`auth.test`) and AWS (STS `GetCallerIdentity`), each off by
      default because it sends the credential to that provider. They share a
      rate limiter, per-call timeouts and an in-memory cache. Stripe is not
      done. See [scanners](scanners.md#3-verification).
- [ ] **Sigstore / gitsign**: verify against the Fulcio root and the Rekor
      log instead of the local git keyring.
- [ ] **SAST**: Semgrep as a plugin, running only over changed files.

## Deliberately out of scope

- Serving `git-upload-pack`. Developers clone from the real remote; a fetch
  path here would be a second, unscanned route to the same objects.
- Rewriting or fixing up commits. The gateway forwards exactly what it
  scanned, or nothing.
- Force pushes. The gateway must never be the reason upstream history
  changes.

## For the portfolio

Reviewers look at three things first, and all three are done:

1. a README with an architecture diagram — **done**
2. one measured result — **done**: see
   [Measured results](../README.md#measured-results), generated from the
   [detection report](detection-report.md) and the [benchmark](benchmark.md)
3. a short demo GIF — **done**: two, at the top of the README and in its
   reviewer-dashboard paragraph, recorded by `make demo-gif`

## Performance work that remains

The floor is now `describe`, a flat ~5.5 ms of three `git` process spawns
per push. Folding `rev-list` and `diff-tree` into the existing
`cat-file --batch` process, or into a single `git log --raw` invocation,
would cut it. It only matters for very small pushes, so it is not urgent.

Per-file parallelism inside a single scanner is the other option, but the
pool parallelises across plugins and there are only two; this becomes
worth doing when SAST and IaC land.

The nine newer secrets rules cost about 9% on a 500-file push (see
[the benchmark](benchmark.md#nine-more-secrets-rules)). If that matters, the
candidates are the per-line rule loop and the regex runs on lines with common
literals ("sk", "token", "auth").

## Corpus work that remains

The frontier now exists. Across both sets the scanner catches 80 of 85
(94.1%), up from 67 of 85 (78.8%) before the nine rules; there are 43
look-alike files and 0 false positives. The detection report's frontier
section has the detail.

The five that remain:

- a pre-1.10 Vault `s.` token, which has no distinctive prefix
- a hex-encoded AWS secret key line
- a hex-encoded AWS access key id
- base64 of a bare AWS secret key, with no key name or prefix even after
  decoding
- an unquoted password in a `.env` file

What would catch them: a hex decoder next to the base64 one would catch the
two hex cases. A dotenv-only unquoted variant of the generic rule is
possible, but it needs its own look-alikes first, because unquoted
secret-named values such as `DB_PASSWORD_FILE=/run/secrets/...` and `${VAR}`
are mostly not secrets. The old Vault format and a bare base64 secret have
nothing to anchor on.

Next shapes to try: whatever a real leak report shows next. The rule is that
a new shape goes in the frontier first.

## Honest gaps

Things a reader should know are missing, rather than discover:

- **Five measured credential shapes are not detected.** Two hex-encoded AWS
  keys, base64 of a bare AWS secret key, a pre-1.10 Vault token and an
  unquoted `.env` password; see [Corpus work that
  remains](#corpus-work-that-remains) and the frontier section of the
  [detection report](detection-report.md).
- **Verification covers three providers.** Stripe keys, Google API keys,
  gateway tokens, JWTs, private keys, generic secret assignments and the nine
  rules added for Azure, npm, PyPI, Vault, Twilio, SendGrid, Slack webhooks and
  Discord webhooks have no provider, so their findings are always `unknown` (reason `no_provider`). For those, a rotated example key and a live
  production key look the same to the policy engine.
- **`ghs_` installation tokens stay `unknown`.** GitHub's `/user` endpoint
  refuses them, so they cannot be checked this way.
- **`gateway scan` never verifies, by design.** Local and CI scans send
  nothing to a third party, so their credential findings are always `unknown`.
- **The verification cache is in memory.** It resets on restart, and the next
  push re-checks each credential, subject to the rate limit.
- **Verification adds latency to pushes.** A push that contains verifiable
  credentials can wait up to `push_budget` (10 seconds by default) for the
  providers.
- **Severity of GitHub and Stripe tokens depends on entropy.** About 1.4% of
  real `ghp_` tokens and 3.7% of real `sk_live_` keys fall under the entropy
  threshold, come out `medium` and are held rather than blocked under the
  example policy. The nine newer rules use a fixed severity for this reason;
  moving the older ones over changes what existing policies do, so it is left
  for a deliberate change.
- **Dashboard sessions are in memory.** A gateway restart logs every reviewer
  out. (Revoking a token, or disabling its user, does end a session at once.)
- **Rate-limit state is in memory too.** The failed-login and failed-token
  counters reset on restart, so a restart clears any lockouts.
- **Ref deletions are rejected by the gateway.** A push that deletes a ref is
  refused, so a leaked branch cannot be cleaned up through it. Deletion support
  is a separate piece of work; the secrets scanner already skips the ref name
  of a deletion so that it will not block one.
- **The public demo's hold page does not list commits.** It shows the
  masked findings and the approve/reject forms, but not the commit list the
  admin dashboard shows for a hold.
- **Audit anchors do not survive a demo reset.** A reset restarts the audit
  chain; anchors published before it no longer match the new chain, though the
  new chain's first entry records the old chain's length and head. The demo's
  audit page ignores anchors from before a reset, so it reports no anchor until
  the next one is published.
- **The demo's admin dashboard is reachable only from inside its container.**
  Demo mode requires a loopback `admin_listen`, so there is no browser path to
  it; metrics and logs come through `docker exec`.
- **A demo reset missed while the process was down is not made up.** On start
  the demo resets only if it has never run before (no epoch file); otherwise it
  waits for the next UTC boundary.
- **No SAST.** Semgrep as a plugin is the intended route; writing a weak
  one in-house would be worse than having none.
- **No Sigstore / gitsign.** Signature checking relies on the git binary's
  own keyring, so keyless signing verifies as "untrusted key".
- **Advisories with neither a curated rating nor a CVSS vector** fall back to
  Medium severity.
- **`describe` costs a flat ~5.5 ms** of three git process spawns per push.
  Only noticeable on very small pushes.
