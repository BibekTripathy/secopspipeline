# Operations

Deploying and running the gateway.

- [Deploying](#deploying)
- [Docker](#docker)
- [Running behind a reverse proxy](#running-behind-a-reverse-proxy)
- [The trust boundary](#the-trust-boundary)
- [Health and metrics](#health-and-metrics)
- [Audit log](#audit-log)
- [Backups](#backups)
- [Upgrading](#upgrading)
- [Troubleshooting](#troubleshooting)

---

## Deploying

The gateway is one static binary plus one data directory. It needs:

- `git` on `PATH` — it shells out for every push
- `openssh-client`, if forwarding over SSH
- a deploy key for the upstream remote
- TLS in front of it

```sh
gateway user  -create alice -config /etc/gateway/gateway.yaml
gateway token -user alice -issue laptop -scopes push -config /etc/gateway/gateway.yaml
gateway serve -config /etc/gateway/gateway.yaml
```

### TLS

An access token travels in the HTTP Basic auth header. **Terminate TLS in
front of the gateway** — Caddy, nginx, a load balancer, anything. The gateway
does not do it itself, because in practice every deployment already has
something in that position.

---

## Docker

```sh
docker run -d --name gateway \
  -p 8080:8080 -p 127.0.0.1:9090:9090 \
  -v gateway-data:/data \
  -v "$PWD/my-gateway.yaml:/etc/gateway/gateway.yaml:ro" \
  -v "$PWD/my-policy.yaml:/etc/gateway/policy.yaml:ro" \
  -v "$PWD/deploy_key:/etc/gateway/deploy_key:ro" \
  ghcr.io/bibektripathy/secopspipeline:latest
```

Or with [docker-compose.yml](../docker-compose.yml):

```sh
docker compose up -d
docker compose exec gateway gateway user  -create alice -config /etc/gateway/gateway.yaml
docker compose exec gateway gateway token -user alice -issue laptop -config /etc/gateway/gateway.yaml
```

### About the image

- **Static, CGO-free binary.** The SQLite driver is pure Go, so there is
  nothing to link against.
- **Alpine base, not scratch or distroless.** The gateway needs `git` and
  `openssh-client` at runtime — hard requirements, not conveniences.
- **Runs as uid 10001.** It writes quarantine repos, a database and an audit
  log, and runs git as itself, so it must not be root.
- **`tini` is the entrypoint**, to reap the git processes every push spawns.
  Without an init, a long-running container accumulates zombies.
- **`linux/amd64` and `linux/arm64`**, with an SBOM and signed build
  provenance.
- **Healthcheck** hits `/healthz`.

### Tags

| Tag | Published on |
|---|---|
| `1.2.3`, `1.2` | a `v1.2.3` git tag |
| `latest` | the newest semver tag |
| `main` | a push to the default branch |
| `sha-<commit>` | every build |

Images are published on a **`v*` git tag** or a push to the default branch —
not on every commit. Pushing to a feature branch runs CI but builds no image.

Images appear under the repository's **Packages**, not Releases. The Releases
page carries the standalone binaries, published on a `v*` tag.

### Verifying provenance

```sh
gh attestation verify oci://ghcr.io/bibektripathy/secopspipeline:latest \
  --repo BibekTripathy/SecOpsPipeline
```

---

## Running behind a reverse proxy

The gateway does not terminate TLS (see [TLS](#tls)), so in practice something
sits in front of it: cloudflared, nginx, Caddy, a load balancer. Two things
then need setting, or the gateway misbehaves quietly:

1. **`server.trusted_proxies`**, so the gateway knows the real client address
   ([reference](configuration.md#server-reverse-proxy)).
2. **`dashboard.origin`**, so the dashboard's same-origin check and cookies
   match the public URL.

### What to expose

The two listeners are different and must not be mixed up:

| Listener | Serves | Public? |
|---|---|---|
| `listen` | git push, and nothing else | yes, this is what developers use |
| `admin_listen` | `/metrics`, `/healthz`, `/readyz` **and** the dashboard (`/dashboard/`, `/api/`) | **no**, except the dashboard paths |

`/metrics` describes your security posture and `/readyz` reveals the state of
your database. Do not publish the admin listener as a whole. Route only the
dashboard paths from a public hostname to it, and let nothing else through.

The dashboard needs these paths on the admin listener, all of them:

- `/dashboard/` and everything under it: the page, `/dashboard/assets/...`
  and the favicon. `/dashboard` without the slash is redirected to
  `/dashboard/` by the server, so allow it too or the redirect never happens.
- `/api/`: the JSON API the page calls, including the login at
  `/api/session`.

Nothing else is needed. In particular, `/` on the admin listener is a 404, so
tell reviewers to open `/dashboard/`.

Use separate hostnames for git and for the dashboard. A repository whose name
starts with `api/` would otherwise be indistinguishable from the dashboard's
`/api/` paths.

### Example: cloudflared (Cloudflare Tunnel) on the same host

`config.yml` for cloudflared, with the gateway on its default loopback
addresses (`listen: 127.0.0.1:8080`, `admin_listen: 127.0.0.1:9090`):

```yaml
tunnel: <TUNNEL_ID>
credentials-file: /etc/cloudflared/<TUNNEL_ID>.json

ingress:
  # Developers push here.
  - hostname: git.example.com
    service: http://127.0.0.1:8080

  # Reviewers open https://review.example.com/dashboard/ . Only the dashboard
  # paths are routed to the admin listener, so /metrics, /healthz and /readyz
  # are not reachable through the tunnel.
  - hostname: review.example.com
    path: ^/(dashboard(/|$)|api/)
    service: http://127.0.0.1:9090

  # Everything else, including review.example.com/metrics, is a 404.
  - service: http_status:404
```

cloudflared treats `path` as a regular expression and matches the first rule
that fits, so the order matters and the final catch-all rule is mandatory.

The matching gateway config:

```yaml
listen: 127.0.0.1:8080
admin_listen: 127.0.0.1:9090      # stays on loopback

server:
  trusted_proxies: ["127.0.0.1/32", "::1/128"]   # cloudflared, same host
  client_ip_header: CF-Connecting-IP             # the default

dashboard:
  enabled: true
  allow_remote: false             # not needed: admin_listen is loopback
  origin: https://review.example.com
```

- **`trusted_proxies`** lists where cloudflared connects from. On the same
  host that is loopback. Cloudflare sets `CF-Connecting-IP` to the client
  address; the gateway reads it only from these peers.
- **`dashboard.allow_remote`** is needed only when `admin_listen` is **not** a
  loopback address, for example in the Docker image, which binds
  `0.0.0.0:9090`, or when the proxy runs on another machine. With cloudflared
  on the same host, keep `admin_listen` on `127.0.0.1` and `allow_remote` off,
  so nothing but the tunnel can reach the dashboard.
- **`dashboard.origin`** is required behind TLS termination. The browser sends
  `Origin: https://review.example.com`, but the gateway sees plain HTTP from
  the proxy, so without it login is refused as cross-origin. An `https://`
  origin also makes the session cookie `Secure` and `__Host-` prefixed.

Check it: from outside, `https://review.example.com/metrics` should be a 404
and `https://review.example.com/dashboard/` should load the login page. After
a failed login, the gateway log line carries the real address in `client_ip`
and the tunnel's in `peer`.

### Other proxies (nginx, Caddy)

These set `X-Forwarded-For`, not `CF-Connecting-IP`. Use the header as the
fallback and list the proxy's own address:

```yaml
server:
  trusted_proxies: ["10.0.0.5/32"]   # the proxy's address as the gateway sees it
  client_ip_header: ""               # X-Forwarded-For only
```

The gateway takes the rightmost `X-Forwarded-For` entry that is not itself a
trusted proxy, so anything a client puts at the left of the header is ignored.
That only holds if your proxy **appends** the connecting address to
`X-Forwarded-For` or **replaces** the header, rather than passing a
client-supplied value through untouched (in nginx,
`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` appends and
`$remote_addr` replaces). Check what your proxy does by sending a request with
a made-up `X-Forwarded-For` and reading `client_ip` in the gateway log. Apply
the same route restriction as above: publish `listen`, and from `admin_listen`
only `/dashboard/` and `/api/`.

### Getting it wrong

- **`trusted_proxies` left empty behind a proxy.** Every client appears as the
  proxy's address. They all share one rate-limit bucket, so one person's
  failed logins or bad git tokens lock **everyone** out of the dashboard or
  of pushing, and the logs show only the proxy.
- **Trusting a range untrusted clients can reach.** Anyone who can connect to
  the gateway from inside a trusted CIDR can choose their address by sending
  `CF-Connecting-IP` or `X-Forwarded-For`, and so dodge the rate limits and
  write a false address into the logs. List only the proxy's own addresses, not
  a whole network, and keep the gateway's ports closed to everything else.
  `/0` is refused at startup.
- **Publishing `admin_listen` as a whole.** `/metrics` and `/readyz` become
  public. Route only the dashboard paths.
- **`dashboard.origin` missing or wrong.** Login fails with a cross-origin
  error. It must equal what the browser shows: scheme, host and port, no
  trailing slash or path.

---

## The trust boundary

This is the one thing that, if misconfigured, makes everything else
decorative:

> **Developers must not have write access to the upstream remote. Only the
> gateway may.**

If both can write, there are two paths to the remote and the gateway is a
suggestion. On GitHub that means branch protection plus the gateway's deploy
key as the only principal that can push to protected branches.

The gateway cannot detect this misconfiguration. Nothing warns you.

---

## Health and metrics

On `admin_listen`, deliberately not on the push port.

| Endpoint | Purpose |
|---|---|
| `/healthz` | **Liveness.** Checks nothing external, so a database blip does not make an orchestrator restart a working gateway. |
| `/readyz` | **Readiness.** *Does* check dependencies, so a failing instance leaves rotation instead of rejecting pushes. |
| `/metrics` | Prometheus exposition. |

```
gateway_pushes_total{verdict="release|block|hold"}
gateway_findings_total{scanner="…",severity="…"}
gateway_findings_suppressed_total
gateway_scanner_errors_total{scanner="…"}
gateway_scanner_seconds_total{scanner="…"}
gateway_scan_duration_seconds_bucket{le="…"}
gateway_held_pushes
gateway_dashboard_login_failures_total{reason="invalid_token|missing_scope"}
gateway_auth_rate_limited_total{listener="dashboard|git",scope="ip|global"}
gateway_scan_skipped_total{scanner="secrets|iac|deps",reason="binary|too-large|skipped-extension|unparseable"}
secops_forward_total{result="ok|failed|abandoned"}
secops_forward_pending
gateway_uptime_seconds
```

`gateway_dashboard_login_failures_total` counts refused dashboard logins by
reason: `invalid_token` (wrong, unknown, expired or revoked) or
`missing_scope` (a valid token without `review`). `gateway_auth_rate_limited_total`
counts requests refused with `429` because the failed-credential limit was
reached, by listener and by `scope`: `ip` (that client address is locked out)
or `global` (the all-clients cap tripped). Neither carries an address, token
or user as a label. Failed logins also go to the gateway log, never to the
audit log.

`secops_forward_total` counts refs sent upstream by outcome. A push is
reported successful to the developer before it is forwarded, so this is where
a failed delivery shows up. `secops_forward_pending` is the number of
released pushes still waiting in the [outbox](#forward-outbox).

### What to alert on

| Signal | Why it matters |
|---|---|
| `gateway_scanner_errors_total` rising | With `fail_closed`, developers are being blocked for reasons unrelated to their code. |
| `secops_forward_total{result="failed"}` rising | Released pushes are not reaching the upstream. The developer was told it worked. |
| `secops_forward_pending` not draining | The upstream is down or rejecting pushes; the pushes are safe but undelivered. |
| `secops_forward_total{result="abandoned"}` rising | Pushes were given up on and need an operator. |
| `gateway_auth_rate_limited_total{scope="global"}` rising | The all-clients cap on failed credentials tripped, so everyone on that listener is being refused until it refills. Likely a distributed guessing attempt. The cap is on by default for the dashboard (30 a minute) and off for git, so this is usually `listener="dashboard"`. Check the log for `rate limit tripped`. |
| `gateway_auth_rate_limited_total{scope="ip"}` rising steadily | One address (or several) keeps hitting the limit: a script with a stale token, or someone guessing. A burst from one office is usually a mistyped or revoked token. If it is every client at once, suspect an unset `server.trusted_proxies`. |
| `gateway_dashboard_login_failures_total` rising | Failed dashboard logins. `invalid_token` is guessing or a revoked token still in someone's browser; `missing_scope` is a real token being used where it cannot work. |
| `gateway_held_pushes` growing | Nobody is reviewing. Held pushes are blocked pushes until someone acts. |
| `gateway_findings_suppressed_total` climbing | The baseline is absorbing more each release — the gateway is being worked around. |
| `gateway_scan_skipped_total` rising | Content is passing through without being fully checked; the `scanner` label says by which scanner. `secrets`: binary, oversized or skip-listed files not searched for secrets. `iac`: oversized or binary infrastructure files. `deps`: a manifest over the limit, or one that does not parse, whose dependencies were not checked. Raise the scanner's `max_file_bytes` if legitimate files are over it, or set its `on_skip` (`secrets:`, `iac:`, `dependencies:` in the policy) to hold or block. |
| `gateway_scan_duration_seconds` p99 rising | Scan cost is landing in developers' push latency. |
| `/readyz` failing | The database is unreachable; pushes will fail. |

A sudden **drop** in `gateway_findings_total` is worth attention too. It
usually means a rule stopped matching, not that everyone started writing
safer code.

---

## Forward outbox

The developer sees success when git's `receive-pack` returns, which is
**before** the push reaches the upstream. That is the tradeoff: they are told
it worked before delivery. In exchange, delivery is durable and visible. A
released push is recorded in the outbox (the `pending_forwards` table) before
the first attempt and removed only once every ref has landed.

If the upstream is down, the push is kept and retried automatically: every
`forward_retry_interval`, with exponential backoff from 30s to one hour,
until `forward_max_attempts`. Each attempt writes an audit entry
(`forwarded`, or `forward_failed` with the attempt number and error). Pushes
to the same ref are delivered oldest first.

**Approved held pushes use the outbox too.** Approving a hold (CLI or
dashboard) queues it here and tries once at once, so a failed first attempt
shows up as `forward_failed` after the `approved` audit entry, with the hold
left `approved` and a pending row. The retrier and `gateway retry` deliver it,
and the quarantine repo is removed only then. If an approved push seems stuck,
look for its id in `gateway retry` output or `secops_forward_pending`.

**Dead rows.** A push is marked dead, with a `forward_abandoned` audit entry
saying why, when:

- the upstream rejects it as a non-fast-forward (someone else moved the ref;
  the gateway never force-pushes),
- `forward_max_attempts` is spent, or
- its quarantine repo or its repo's upstream is gone.

Dead rows and their quarantine repos are **never deleted automatically**:
they hold commits the developer believes were delivered. Resolve each one by
hand (for a non-fast-forward, the developer rebases and pushes again) and
re-queue it once the cause is fixed.

**Retrying by hand.** The background retrier handles ordinary outages. To
act sooner, or on dead rows, use `gateway retry`:

```sh
gateway retry                    # pending pushes that are due now
gateway retry -push <id>         # one push, due or not, dead or not
gateway retry -all               # also re-queue dead pushes (fresh attempt budget)
```

It prints one line per push (`forwarded`, `failed`, `abandoned` or
`skipped`, with the attempt count and the error) and exits non-zero if any
push was not delivered. Rows are leased, so it will not push a row the
running gateway is already working on; it reports it as `skipped`. A push that
is still waiting behind an older one for the same ref is also `skipped`.
Re-queueing a dead non-fast-forward just fails the same way again until the
developer has rebased and pushed.

**Disk usage.** Every undelivered push keeps its quarantine repo under
`quarantine/pushes/` until it is delivered, so a long outage grows that
directory by the size of each push released during it, and dead rows keep
theirs indefinitely. Watch `secops_forward_pending`, and clear dead rows
rather than letting them accumulate.

---

## Audit log

Every verdict is one JSON line in `<data_dir>/audit.jsonl`, each carrying the
SHA-256 of the previous entry. Append-only is enforced by the format, not by
file permissions:

```sh
gateway audit -verify
# audit log intact: 1284 entries verified
```

Editing or removing a past entry breaks the chain, and `-verify` names the
first entry that does not match. Review decisions are appended too, so the
trail shows **who released a held push**, not merely that it was held.

A review decision is one entry whose verdict is `approved`, `rejected` or
`expired`. The actor is the reviewer's **username** (`system` for expiry), and
`reasons` carries `review: <verdict>`, `note: <why>` (required for approve and
reject) and `via: <channel>`, for example `cli`. Like pushes, review decisions
fail closed: the entry is written while the database change is still
uncommitted, so if the log cannot be written the decision is rolled back, the
hold stays pending and nothing is forwarded or cleaned up. The one gap is a
database `COMMIT` that fails after the entry was written: the log then says
decided while the hold is still pending. That is logged as an error; the safe
direction, since nothing was released, and the reviewer can decide again.

After a release or an approval, forwarding adds one entry per ref: verdict `forwarded` when
the ref landed upstream, or `forward_failed` with the attempt number and the
error in `reasons`.

Each entry records the push id, repo, ref, `old..new`, the actor, the verdict,
the finding count and the rules that fired. **Findings themselves are not in
the audit log** — those are in the SARIF report, so the audit log stays small
and contains no file content.

**The audit log fails closed.** The verdict is written (and fsynced) before it
takes effect. If the entry cannot be written (disk full, read-only volume,
closed or unwritable file), the push is rejected with `audit log unavailable;
push rejected` whatever the verdict was, and nothing is forwarded or parked
for review. A push is never released without an audit entry. Restore the
log's storage and the developer can simply push again.

**Concurrent writers are safe.** `gateway retry` and `gateway review` can run
while `gateway serve` is running. Each append takes an exclusive advisory lock
(`flock`) on `audit.jsonl` and chains from the entry actually at the end of the
file, so entries from different processes never fork the chain. The lock is
held only for the write and fsync. It is advisory: it protects writers that go
through the gateway, not an editor or a script touching the file directly.

Run `gateway audit -verify` on a schedule. A chain that breaks between two
runs tells you something touched the file. Add `-anchors` to also catch
truncation and rewrites; see [Anchoring](#anchoring).

**Crash recovery.** A crash during an append can leave the last line torn:
partial JSON with no trailing newline. On start (and on any later append that
finds one, for example after another process crashed mid-write) the gateway,
under the file lock, moves the torn bytes to a sidecar file,
`audit.jsonl.torn-<unix-timestamp>` next to the log, truncates the log back to
the end of the last complete line and fsyncs. It logs a warning naming the
sidecar. The torn entry was never fsynced, so its verdict had not taken
effect; the next entry chains from the last good one and `gateway audit
-verify` passes. Keep the sidecar as evidence; nothing deletes it.

Only the **final, unterminated** line is repaired. A line that ends in a newline
but does not parse, or any damaged line before the last, is not something a
crash produces; it is corruption or tampering. The gateway refuses to start
(or `-verify` fails) and leaves the file untouched.

### What the hash chain does not protect against

The chain detects edits and removals *in the middle* of the log. On its own it
does not detect:

- **Tail truncation.** Deleting the newest N entries leaves a shorter log
  whose chain is still valid. Nothing in the file says how long it should be.
- **A full rewrite.** Anyone with write access to the file can alter entries
  and recompute every hash after them; the result verifies.
- **Deletion of the whole file.** An absent or empty log verifies as an empty
  chain.

### Anchoring

Anchoring closes those gaps by keeping a copy of the log's head somewhere the
gateway's operators cannot rewrite. While `gateway serve` runs it publishes an
**anchor** (the entry count `seq`, the hash of that newest entry, and the time)
at startup, every `audit.anchor_interval` (default `5m`) and once at shutdown.
It publishes only when the head has changed, and it reads the head from the
file under the audit lock, so entries appended by `gateway retry` and `gateway
review` are included.

The anchor is written as one structured log line through the gateway's logger:

```json
{"time":"2026-12-03T10:00:00Z","level":"INFO","msg":"audit anchor","seq":1284,"hash":"9f2c...","anchor_time":"2026-12-03T10:00:00Z"}
```

Ship gateway logs to your SIEM or syslog as you already do; that is where the
anchors are kept. The time is `anchor_time` rather than `time` because the log
record already uses `time` for itself. Publishing failures are logged as
warnings and retried on the next interval; they never affect pushes.

To check the log against the anchors, export the gateway log (or just the
`audit anchor` lines) from the place it was shipped to, and run:

```sh
gateway audit -verify -anchors exported-gateway.log
# audit log intact: 1290 entries verified, 52 anchors matched
# latest anchor: seq 1284 (time 2026-12-03T10:00:00Z); 6 later entries are not covered by any anchor
```

The file may be the whole exported log: lines that are not anchors are
ignored. Both `log.format: json` and `text` lines are understood, and so are
bare anchor JSON objects (`{"seq":..,"hash":..,"time":..}`). For every anchor
the log must hold an entry at that position with that exact hash. Otherwise
`-verify` prints `log truncated or rewritten: anchor at seq N (time T) hash X
not found` (or `mismatched`) and exits non-zero. A file with no anchors in it
is an error, so a wrong file name cannot pass silently. Without `-anchors`,
`-verify` behaves as before.

What anchoring does and does not give you:

- **Covered:** truncation of the tail, a full rewrite, or deletion of the log,
  for every entry up to the **latest anchor**. `-verify` reports that anchor
  and how many entries come after it.
- **Not covered: the window since the last anchor.** Entries appended after it
  can still be dropped or rewritten undetected until the next anchor is
  published. Shorten `audit.anchor_interval` to shrink the window.
- **Only as safe as where the logs go.** Anchors on the gateway host, or in a
  store the gateway's operators can edit or expire, prove nothing. Ship logs
  off-host, to a system with retention the gateway's operators cannot shorten
  or delete from, and keep that retention at least as long as the audit log.
- **Off when `audit.anchor_interval` is `0s`** (a bare `0` is not accepted for
  durations). Then the three gaps above are open again.

Treat `-verify` without anchors as proof against accidental damage and casual
edits, and protect the file with filesystem permissions as well.

The [public demo](demo.md#tamper-with-the-audit-log) lets visitors try all of
this on a copy of its log: a single edit, and a rewrite with every later hash
recomputed.

### SARIF reports

`<data_dir>/reports/<push-id>.sarif.json`, readable by GitHub code scanning,
VS Code and most security dashboards. Output is byte-deterministic, so two
runs over the same findings produce identical files and reports stay
diffable.

Baseline-waived findings appear here too, marked with SARIF's own suppression
mechanism and carrying their justification — nothing is silently dropped.

---

## Startup sweep

A crash mid-push leaves its `quarantine/pushes/<id>.git` directory behind.
On every `gateway serve` start, before the listener and the outbox retrier
come up, the gateway removes directories nothing refers to any more. It
**keeps** a directory if:

- a held push that is `pending` or `approved` records it (an approval that
  failed to forward leaves the repo as the only copy of the objects), or
- any `pending_forwards` row records it, `pending` **or** `dead` (dead rows
  wait for `gateway retry`, which needs the objects), or
- anything inside it was modified in the last 10 minutes, in case
  `gateway review` or `gateway retry` is using it right now.

Only `<16 hex chars>.git` directories directly under `pushes/` are
candidates. Other names, files and symlinks are left alone and never
followed, and `mirrors/` is not touched. References are matched on the push
id in the recorded path, so a moved `data_dir` or a differently spelled path
cannot cause a deletion.

If the database cannot be read, the sweep is skipped (a warning is logged)
and startup continues: leaving disk used is better than deleting a held or
undelivered push. The log shows each removal and one summary line
(`removed`, `kept_referenced`, `skipped_recent`, `ignored`). A directory
skipped as recent is collected on the next start.

---

## Backups

Back up `data_dir`. In order of how much it hurts to lose:

| Path | Why |
|---|---|
| `audit.jsonl` | The record of every verdict ever reached. Not reconstructible. |
| `quarantine/pushes/` | Objects of pushes awaiting review, and of released pushes not yet delivered. Losing these means held pushes can never be approved and queued ones are lost. |
| `gateway.db` | Users, tokens, the held-push queue and the forward outbox. Tokens can be reissued; the queues cannot. |
| `reports/` | Useful history, but regenerable in principle. |
| `quarantine/mirrors/` | Caches of upstream. Safe to lose; they refetch. |
| `advisories/` | Cache. Safe to lose. |

SQLite is in WAL mode, so copy the `.db`, `.db-wal` and `.db-shm` files
together, or stop the gateway first.

---

## Upgrading

The gateway is a single binary and the schema uses `CREATE TABLE IF NOT
EXISTS`, so upgrading is: stop, swap, start.

Before restarting, be aware that **held pushes survive but in-flight ones do
not** if the process is killed — a push being scanned when the process dies is
simply rejected, which is the safe outcome. A normal stop (SIGTERM, which
`docker compose stop` and `systemctl stop` send) drains instead: the gateway
logs `shutting down; waiting for in-flight pushes`, stops accepting new ones and
waits up to `server.shutdown_timeout` (default 30s) for the rest to get their
verdict; past that it logs `shutdown deadline reached; cutting off in-flight
pushes` and blocks them. Give the stopper more time than that: `stop_grace_period:
45s` in Compose (Docker's default 10s would kill the drain), or `TimeoutStopSec=45`
in a systemd unit.

Held pushes are keyed by quarantine path on disk, so they remain approvable
across a restart. Released pushes still in the forward outbox are resumed by
the retrier's first pass after startup.

---

## Troubleshooting

**Pushes fail with `could not reach the gateway`**
The pre-receive hook could not reach the unix socket. Check the gateway is
running and that `data_dir` is writable by the user git runs as. The hook
fails closed on purpose.

**Pushes fail with `bad object`**
The gateway cannot see the quarantined objects. This is almost always a
permissions problem on `data_dir`, or `git` missing from `PATH` inside the
container.

**Every push is blocked and findings look unrelated**
Check `gateway_scanner_errors_total`. With `fail_closed: true`, a crashing
scanner blocks everything. The gateway logs the failing plugin at error level.

**A baseline entry is not suppressing anything**
Check the glob. `*` does not cross `/`; use `**/` to match at any depth. A
pattern with no `/` is matched against the base name, so `*_test.go` works
as expected.

**git refuses to push: `repository not found` / `is not configured on this gateway`**
Repo names are limited to at most two identifier-like segments and must be
listed in `repos:`; the gateway answers 404 for any other name (after
authenticating the token). Check the path in your remote URL matches the key.

**git push fails with HTTP 413**
The push is larger than `scan.max_push_bytes`, measured after gzip. Split the
push, or raise the limit if the size is legitimate.

**git push fails with HTTP 503 or 429**
503 means `limits.max_concurrent_pushes` pushes were already running; 429
means the user exceeded `limits.pushes_per_minute`, or the client address is
locked out after repeated bad tokens (`limits.auth_failures`; the response text
says "too many failed authentication attempts"). All carry `Retry-After`, so
retrying shortly succeeds. Raise the limits if this is ordinary load.

**Everyone is locked out of the dashboard, or of git, at once**
Almost always an unset `server.trusted_proxies` behind a proxy: every client
shares the proxy's address and so one bucket. The log lines show the same
`client_ip` for everyone. See
[Running behind a reverse proxy](#running-behind-a-reverse-proxy). If the
addresses are correct and `gateway_auth_rate_limited_total{scope="global"}` is
rising, the all-clients cap tripped; see
[what to alert on](#what-to-alert-on).

**A reviewer is logged out unexpectedly**
Sessions end when the gateway restarts and when the session's token is
revoked or has expired, or its user is disabled. The log says
`dashboard session ended: token no longer valid`.

**Pushes are slow to start and the log shows mirror refresh warnings**
The upstream is slow or unreachable. Each refresh is bounded by
`upstream.fetch_timeout` and attempted at most once per
`upstream.fetch_min_interval` per repo; the push continues against the
existing mirror.

**A held push cannot be approved: `quarantine is gone`**
It expired (`hold_expiry`) and its objects were reclaimed, or the data
directory was restored from a backup that predates the push. The developer
has to push again.

---

## See also

- [Configuration](configuration.md) — every setting
- [Architecture](ARCHITECTURE.md) — threat model and internals
- [Using the gateway](usage.md) — the CLI
