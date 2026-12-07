# Configuration

Two files: the gateway config, and the policy it evaluates. Both ship as
documented examples in [`configs/`](../configs).

- [Gateway config](#gateway-config)
- [Server (reverse proxy)](#server-reverse-proxy)
- [Dashboard](#dashboard)
- [Scanning](#scanning)
- [Upstream credentials](#upstream-credentials)
- [Limits](#limits)
- [Audit](#audit)
- [Repositories](#repositories)
- [Demo mode](#demo-mode)
- [Validation at startup](#validation-at-startup)

---

## Gateway config

[`configs/gateway.example.yaml`](../configs/gateway.example.yaml) for local
use, [`configs/gateway.docker.yaml`](../configs/gateway.docker.yaml) baked
into the image.

```yaml
listen: 0.0.0.0:8080          # where developers push
admin_listen: 127.0.0.1:9090  # /metrics, /healthz, /readyz
data_dir: /data

policy_file: /etc/gateway/policy.yaml
baseline_file: ""             # optional, accepted findings
hold_expiry: 168h             # reclaim un-reviewed holds

log:
  level: info                 # debug | info | warn | error
  format: json                # json | text
```

| Setting | Default | Notes |
|---|---|---|
| `listen` | `127.0.0.1:8080` | The push endpoint. Put TLS in front of it. |
| `admin_listen` | `127.0.0.1:9090` | Operational endpoints. Empty disables them. |
| `data_dir` | `./data` | Everything stateful lives here. |
| `policy_file` | *(built-in default)* | See [policy](policy.md). Its `secrets:` section sets the scan size limit, skip globs and what a skipped file does to the verdict; `iac:` and `dependencies:` set the size limit and skip handling of those scanners. |
| `baseline_file` | *(none)* | See [baselines](policy.md#baselines). |
| `hold_expiry` | `168h` | Zero disables automatic expiry. |

### Why `admin_listen` is separate

`/metrics` describes your security posture — block rates, which scanners
fire, how much the baseline is absorbing. That is not something to hand to
everyone who holds a push token. **The gateway refuses to start if
`admin_listen` equals `listen`.**

In a container, bind it to loopback on the host side
(`-p 127.0.0.1:9090:9090`) and let your scraper reach it over the Docker
network.

### What lives in `data_dir`

```
data/
├── gateway.db              users, tokens, held pushes, forward outbox
├── audit.jsonl             hash-chained verdict log
├── hook.sock               unix socket the pre-receive hook calls back on
├── advisories/             cached OSV records
├── quarantine/
│   ├── mirrors/            persistent mirrors of upstream remotes
│   └── pushes/             per-push bare repos, deleted after a verdict;
│                           kept for held pushes and undelivered releases
└── reports/                SARIF, one per push
```

**Back this up.** `audit.jsonl` is the record of every verdict the gateway has
ever reached, and `quarantine/pushes/` holds the objects of any push currently
awaiting review — losing it means those pushes can never be approved.

---

## Server (reverse proxy)

```yaml
server:
  trusted_proxies: []                  # CIDRs of reverse proxies you run
  client_ip_header: CF-Connecting-IP   # "" means X-Forwarded-For only
  shutdown_timeout: 30s                # how long SIGTERM waits for in-flight pushes
```

Behind a reverse proxy (cloudflared, nginx, Caddy, a load balancer) every
connection arrives from the proxy's address. The gateway uses the client
address for the failed-login and failed-token rate limits
([dashboard](#login-rate-limiting), [git](#git-credential-backoff)) and for
its logs, so it must know which proxies to believe. See
[Running behind a reverse proxy](operations.md#running-behind-a-reverse-proxy)
for deployment examples.

| Setting | Default | Notes |
|---|---|---|
| `trusted_proxies` | *(empty)* | CIDRs of the proxies whose forwarding headers are believed. Empty trusts nothing: every request is attributed to its TCP peer. |
| `client_ip_header` | `CF-Connecting-IP` | A header that carries exactly one client address, set by the trusted proxy. An empty string means `X-Forwarded-For` only. |
| `shutdown_timeout` | `30s` | How long `gateway serve` waits, after SIGTERM or SIGINT, for pushes already in flight to get their verdict before it aborts their scans and drops their connections. Must not be negative; `0s` cuts them off at once. |

**Shutdown.** On SIGTERM the gateway logs `shutting down; waiting for in-flight
pushes`, stops accepting connections, and lets every push already being
scanned finish and receive its real verdict. It exits after the last one, with
a final audit anchor. If `shutdown_timeout` passes first it logs `shutdown
deadline reached; cutting off in-flight pushes` (with the number cut off),
aborts those scans and closes the connections; those pushes are blocked, not
released, and the final `gateway stopped` line says `shutdown_deadline_reached=true`.
Whatever stops the process must wait longer than `shutdown_timeout` plus
about 15 seconds (the final anchor takes at most 10), or it will be killed
mid-drain: set `stop_grace_period` in Compose, or `TimeoutStopSec` in systemd.

**How the client address is chosen.**

- The forwarding headers are read **only when the direct TCP peer is inside a
  `trusted_proxies` CIDR**. From any other peer they are never read, so a
  client that reaches the gateway directly cannot claim another address by
  sending `CF-Connecting-IP` or `X-Forwarded-For`. With `trusted_proxies`
  empty, forwarding headers are never read at all.
- From a trusted peer, the client is the value of `client_ip_header` when it
  is present exactly once and is a valid IP address (no IPv6 zone). Otherwise
  `X-Forwarded-For` is used, which is always the fallback.
- `X-Forwarded-For` is read from the right (all header lines are joined, then
  split on commas). Entries that are themselves trusted proxies are skipped,
  and the first entry that is not trusted is the client. Entries may carry a
  port. If every entry is a trusted proxy, the leftmost one is used.
- Any value that does not parse (an empty or malformed entry, or an IPv6
  zone) makes the gateway fall back to the TCP peer instead of guessing. At
  most 32 entries are examined, counted from the right; a longer chain of
  trusted hops also falls back to the peer.
- IPv4-mapped IPv6 addresses (`::ffff:10.0.0.5`) are treated as the IPv4
  address.

The resolved address is used for git push authentication and its rate limit,
the dashboard login and its rate limit, and log lines. Log lines carry
`client_ip`, plus `peer` (the TCP peer) when the request came through a
trusted proxy.

**Validation.** These are refused at startup, with the entry named in the
error:

| Mistake | Why |
|---|---|
| a bare IP such as `10.0.0.5` | must be CIDR; for one host write `10.0.0.5/32` |
| host bits set, such as `10.0.0.5/24` | the error suggests the masked form (`did you mean 10.0.0.0/24?`) |
| a `/0` prefix (`0.0.0.0/0`, `::/0`) | it would trust every peer and let anyone spoof their address |
| an IPv4-mapped IPv6 prefix such as `::ffff:10.0.0.0/104` | peers are unmapped before matching, so it could never match; use the IPv4 form |
| an empty entry | nothing to trust |
| a `client_ip_header` that is not a valid HTTP header name (an RFC 9110 token) | it could never match a header |
| `client_ip_header: X-Forwarded-For` | it is always the fallback and has list semantics; use `""` for `X-Forwarded-For` only, or a single-address header |

Examples:

```yaml
# cloudflared on the same host
server:
  trusted_proxies: ["127.0.0.1/32", "::1/128"]
  client_ip_header: CF-Connecting-IP

# nginx or Caddy on 10.0.0.5, setting X-Forwarded-For
server:
  trusted_proxies: ["10.0.0.5/32"]
  client_ip_header: ""
```

**Two mistakes to avoid.** Forgetting `trusted_proxies` behind a proxy makes
every client appear as the proxy's address, so all clients share one
rate-limit bucket and the logs name only the proxy. Trusting a range that
untrusted clients can reach lets them spoof their address. List only the
proxies themselves.

---

## Dashboard

```yaml
dashboard:
  enabled: true               # the code default; see below
  allow_remote: false         # mount on a non-loopback admin_listen
  session_ttl: 8h             # how long a login lasts
  origin: ""                  # public origin behind a TLS proxy, e.g. https://gateway.example.com
  login_limit:                # backoff for failed logins, per client address
    free_attempts: 5
    base_delay: 1s
    max_delay: 15m
    forget_after: 1h
    max_tracked_ips: 10000
    global_failures_per_minute: 30   # 0 disables the all-clients cap
```

The [reviewer dashboard](usage.md#reviewer-dashboard) is served on the admin
listener at `/dashboard/`, with its JSON API under `/api/`.

| Setting | Default | Notes |
|---|---|---|
| `enabled` | `true` | Whether the dashboard is wanted. It is still mounted only when the admin listener is loopback or `allow_remote` is set, and never when `admin_listen` is empty. The shipped example configs leave the whole block commented out, so these defaults apply. |
| `allow_remote` | `false` | Permits mounting on an `admin_listen` that is not loopback (`127.0.0.0/8`, `::1`, `localhost`; `0.0.0.0`, `::` and a bare `:9090` are not loopback). Off by default because the login accepts personal access tokens: reaching it over a network should be deliberate, and behind TLS. |
| `session_ttl` | `8h` | Lifetime of a login. Must be positive. Sessions are held in memory, so a gateway restart also ends them. A session re-checks its token on every request, so revoking the token, its expiry or disabling the user ends the session on its next request. |
| `origin` | *(empty)* | The `scheme://host[:port]` browsers use. Login and every state-changing request must carry an `Origin` header equal to it; empty means the request's own scheme and host. Set it behind a reverse proxy that terminates TLS, where the gateway would otherwise see its internal address. An `https://` origin also makes the session cookie `Secure` and `__Host-` prefixed. Must be an absolute `http` or `https` origin with no path, query, fragment or credentials. |
| `login_limit` | see [below](#login-rate-limiting) | Backoff for failed logins. |

When the dashboard is enabled but the admin listener is not loopback and
`allow_remote` is off, `gateway serve` starts without it and logs a warning
that says so. The Docker image binds `admin_listen` to `0.0.0.0`, so the
dashboard stays off there until you set `allow_remote: true` (see
[`configs/gateway.docker.yaml`](../configs/gateway.docker.yaml)); publish the
port only behind TLS.

The gateway does not terminate TLS itself. For remote use, put a TLS reverse
proxy in front of the admin listener and set `origin` to its public URL.

### Login rate limiting

`dashboard.login_limit` slows down anyone guessing tokens at the login. All
six settings are optional; an omitted one keeps its default.

| Setting | Default | Notes |
|---|---|---|
| `free_attempts` | `5` | Failures a client address may make before backoff starts. At least 1. |
| `base_delay` | `1s` | The first lockout. Must be positive. |
| `max_delay` | `15m` | The longest single lockout. At least `base_delay`. |
| `forget_after` | `1h` | A client idle this long starts fresh. At least `max_delay`. |
| `max_tracked_ips` | `10000` | How many client addresses are remembered. At least 1. |
| `global_failures_per_minute` | `30` | Failures per minute across all clients. `0` disables this cap; it must not be negative. |

- **Key.** Failures are counted per client address (see
  [Server](#server-reverse-proxy)); an IPv6 address is keyed by its `/64`
  prefix, so one host cannot rotate through its own prefix.
- **Lockout.** After *k* failures the lockout is 0 while *k* is below
  `free_attempts`, and otherwise `min(base_delay * 2^(k - free_attempts),
  max_delay)`. With the defaults the fifth failure locks the address out for
  1s, the sixth for 2s, and so on up to 15m.
- **Memory.** Entries idle for `forget_after` are forgotten. At most
  `max_tracked_ips` are kept; when the table is full the least recently used
  entry is dropped and, if seen again, starts fresh. The all-clients cap bounds
  what an attacker gains by rotating addresses to force that.
- **Global cap.** `global_failures_per_minute` limits failures across every
  client together. When it is exhausted, logins from everyone are refused
  until it refills, which is why `scope="global"` in the
  [metric](operations.md#what-to-alert-on) is worth an alert.
- **A refused attempt** gets `429` with `Retry-After` and
  `{"code":"rate_limited"}`, and the token is not checked. Every attempt is
  counted as a failure before the token is looked at; a login that succeeds
  refunds its own attempt but does not forgive earlier failures.
- Wrong and unknown tokens get the identical `401` and take the same minimum
  time (250ms), so the response does not say which it was.
- Failed logins are counted in `gateway_dashboard_login_failures_total` and
  written to the gateway log (never to the [audit log](#audit)), and no token
  material is logged.

Settings are checked at startup; an error names the setting, for example
`dashboard.login_limit: max_delay (1s) must be >= base_delay (15m)`.

### The `review` token scope

Signing in needs a token with the `review` scope (or `admin`, which implies
every scope):

```sh
gateway token -user alice -issue dashboard -scopes review -repos acme/api
```

`review` allows viewing held pushes and the audit log and approving,
rejecting or expiring holds, within the token's `-repos` allowlist. It does not allow
pushing. The older `approve` scope remains reserved and is enforced nowhere.
`-scopes` accepts only `push`, `approve`, `review` and `admin`.

---

## Scanning

```yaml
scan:
  workers: 4                  # concurrent scanner plugins per push
  timeout: 5m                 # bounds the whole scan for one push
  max_push_bytes: 536870912   # 512 MiB uncompressed; larger pushes get 413
  iac: true
  require_signed_commits: false
  verify:
    github: {enabled: false, api_url: https://api.github.com}
    slack:  {enabled: false, api_url: https://slack.com/api}
    aws:    {enabled: false, sts_url: https://sts.amazonaws.com, region: us-east-1}
    timeout: 5s              # per provider call
    rate: 2                  # calls per second, shared by all providers and pushes
    burst: 5
    max_calls_per_push: 20
    push_budget: 10s         # all verification for one push
    cache_ttl: 1h
    cache_entries: 10000
  dependencies:
    enabled: false
    endpoint: ""              # an OSV mirror, for air-gapped deployments
    timeout: 15s
    cache_ttl: 24h
```

**`workers`** parallelises across *plugins*, not across files. With the
current four scanners, raising it past 4 buys nothing. It will matter when
SAST lands.

**`verify.<provider>.enabled`** turns on a live check of a matched credential,
so a policy can block a working key while merely holding a rotated one. The
providers are `github`, `slack` and `aws`, and each is **off by default.
Enabling a provider sends the credentials it matches to that provider.** Turn
one on only where that is acceptable. What each check does, and what its
statuses mean, is in [scanners](scanners.md#3-verification).

**`api_url`** (GitHub and Slack) and **`sts_url`** (AWS) set the endpoint each
check calls. **`region`** is the AWS region the STS request is signed for.
Endpoints must be `https`; plain `http` is accepted only on loopback, for
tests. Redirects are never followed.

**`timeout`**, **`rate`**, **`burst`**, **`max_calls_per_push`** and
**`push_budget`** bound what verification costs a push. `timeout` applies to
each provider call. `rate` and `burst` set one token bucket that every
provider and every push shares. When it is empty, the finding is `unknown`
with reason `rate_limited`, and the scanner does not wait. `max_calls_per_push`
caps the calls in one push, and `push_budget` caps the verification time for
one push. A push that contains verifiable credentials can take up to
`push_budget` longer, which is 10 seconds by default.

**`cache_ttl`** and **`cache_entries`** control the answer cache. Only
`verified` and `unverified` answers are cached, never `unknown`. The cache is
in memory, so it starts empty after a restart.

**`verify_secrets`** has been removed. Setting it to `true` is now a startup
error that names `scan.verify.<provider>.enabled`. Setting it to `false` is
accepted and ignored.

**`max_push_bytes`** is measured on the request body *after* gzip is
undone, so a small compressed body that inflates past the limit is rejected
too. A push over the limit gets `413 Request Entity Too Large` and nothing is
quarantined or forwarded. Zero is unlimited.

**`dependencies.enabled`** is off by default because it makes a network call
on any push that changes a manifest. With it on, only *changed* manifests are
parsed, so a push that does not touch dependencies costs nothing.

**`dependencies.timeout`** is short on purpose. This sits in the push path,
and a developer waiting on an unreachable vulnerability database is worse
than a failed scan that `fail_closed` can act on.

---

## Upstream credentials

```yaml
upstream:
  ssh_key_path: /etc/gateway/deploy_key
  known_hosts_path: /etc/gateway/known_hosts
  forward_timeout: 2m         # bounds one attempt to push upstream
  forward_max_attempts: 20    # then the push is marked dead
  forward_retry_interval: 30s # how often due retries are looked for
  fetch_timeout: 30s          # bounds one refresh of a repo's mirror
  fetch_min_interval: 10s     # at most one refresh per repo per interval
```

This is the key the gateway forwards released pushes with, and it is the
whole basis of the design:

> **Developers must not have write access to the upstream remote.** Only the
> gateway does. If both can write, there are two paths to the remote and the
> gateway is merely a suggestion.

The gateway checks the key's permissions at startup and refuses to run if it
is group- or world-readable. It never force-pushes.

`known_hosts_path` pins the upstream host key. Leaving it empty disables host
verification, which is acceptable in a lab and not in production. In that case
the gateway logs a warning at startup.

`forward_timeout` (default `2m`, must be positive) bounds one attempt to push
a released push upstream. Forwarding is detached from the developer's
connection, so a client that disconnects does not cancel delivery and this
timeout is what keeps a hung remote from blocking it forever.

`forward_max_attempts` (default `20`, at least 1) is how many times a released
push is sent upstream before it is marked **dead** and left for an operator.
Attempts back off exponentially from 30s, capped at one hour, so the default
spans roughly a day. A non-fast-forward rejection is final immediately and
does not use the budget: the gateway never force-pushes.

`forward_retry_interval` (default `30s`, must be positive) is how often the
background retrier wakes to look for pushes whose next attempt is due. It
bounds how late a retry can be, not how often one happens.

`fetch_timeout` (default `30s`, must be positive) bounds one refresh of a
repo's upstream mirror. The refresh holds that repo's mirror lock, so without
it one hung upstream would stall every push to the repo.

`fetch_min_interval` (default `10s`, zero refreshes every time) is the least
time between two refreshes of one mirror, counted from the last *attempt*, so
an unreachable upstream costs at most one `fetch_timeout` per interval. The
mirror is refreshed only when a client asks for the ref advertisement
(`info/refs`), never while receiving the push itself: `git push` always
advertises first, and refreshing again in between could move the mirror's
refs under the client and make receive-pack reject the push. A stale mirror
only makes the scanned range wider, never narrower. A failed refresh is
logged and the push continues against the mirror as it was.

---

## Limits

```yaml
limits:
  max_concurrent_pushes: 0    # receive-packs at once, gateway-wide; 0 = unlimited
  pushes_per_minute: 0        # per user; 0 = unlimited
  push_burst: 0               # back-to-back pushes allowed; 0 = pushes_per_minute
  auth_failures:              # backoff for failed git credentials, per client address
    free_attempts: 20
    base_delay: 1s
    max_delay: 15m
    forget_after: 1h
    max_tracked_ips: 10000
    global_failures_per_minute: 0    # 0 = no all-clients cap
```

`max_concurrent_pushes`, `pushes_per_minute` and `push_burst` apply to
`git-receive-pack` (the push itself), not to `info/refs`. They are checked
after authentication and the repository check. `auth_failures` is separate and
is described [below](#git-credential-backoff).

`max_concurrent_pushes` bounds how many pushes are quarantined, scanned and
held in memory at once. A push over the cap is refused immediately with
`503 Service Unavailable` and `Retry-After: 5`; it is not queued.

`pushes_per_minute` is a per-user token bucket holding `push_burst` tokens
(or `pushes_per_minute` when `push_burst` is zero). A push without a token
gets `429 Too Many Requests` with `Retry-After` set to when the next token
is due. The key is the token's user, so one user's many tokens share a bucket.

### Git credential backoff

`limits.auth_failures` slows down anyone guessing push tokens. It takes the
same six settings as [`dashboard.login_limit`](#login-rate-limiting), with
the same meaning and validation, but different defaults:

| Setting | Default |
|---|---|
| `free_attempts` | `20` |
| `base_delay` | `1s` |
| `max_delay` | `15m` |
| `forget_after` | `1h` |
| `max_tracked_ips` | `10000` |
| `global_failures_per_minute` | `0` (no all-clients cap) |

The defaults are generous and the global cap is off because a whole team may
share one NAT address, and one developer's stale token should not lock out the
rest.

- Only requests that **present a token** are counted. Git's first request,
  which carries no credentials, is not.
- A valid token refunds its attempt, and so does a backend fault (a database
  error is not the client's failure). Earlier failures are not forgiven.
- While an address is locked out the git listener answers `429` with
  `Retry-After` and does not check the token. This is separate from the
  per-user `pushes_per_minute` limit, which is keyed by user and unchanged.
- Refusals are counted in `gateway_auth_rate_limited_total{listener="git"}`.

---

## Audit

```yaml
audit:
  anchor_interval: 5m         # publish the audit head; 0s disables
```

`anchor_interval` (default `5m`, must not be negative; write `0s` to disable —
a bare `0` is rejected for durations, as for `hold_expiry`) is how often
`gateway serve` publishes the current head of the audit log (entry count and
hash) as a structured log line (`msg: audit anchor`, `seq`, `hash`,
`anchor_time`). It publishes only when the head changed, plus once at startup
and once at shutdown. Ship gateway logs off-host with retention operators
cannot shorten; `gateway audit -verify -anchors <exported log>` then detects
tail truncation and full rewrites up to the latest anchor. See the
[Audit log](operations.md#audit-log) section of the operations guide.

---

## Repositories

> **Breaking change: only listed repositories are accepted.** The gateway now
> rejects (HTTP 404, `repository "x" is not configured on this gateway`) any
> push to a repo name that is not a key under `repos:`, after authentication
> and before creating anything on disk. Previously any name was accepted: the
> gateway created a mirror for it and "released" the push without forwarding
> it anywhere. **Migration:** list every repository developers push through
> the gateway under `repos:`, with its upstream `url`, before upgrading.

```yaml
repos:
  acme/api:
    url: git@github.com:acme/api.git
    policy_file: ./configs/policy.acme-api.yaml      # optional
    baseline_file: ./configs/baseline.acme-api.yaml  # optional
```

The key is the path developers push to:
`http://gateway:8080/acme/api.git`. Names are limited to at most two
identifier-like segments, so a crafted path cannot escape the quarantine root.

Names that would map to the same quarantine directory are rejected at startup.
Each repo gets one mirror directory named after the repo with every character
outside `A-Za-z0-9_-` replaced by `_`, so `acme/api` and `acme_api` (or
`a.b` and `a_b`) would share one mirror and mix their objects and refs. The
gateway refuses to start and names both repos:

```
repos "acme/api" and "acme_api" would share the mirror directory "acme_api"; rename one
```

Keys must also not end in `.git`: the gateway strips that suffix from the
request path, so such a key could never match a push.

Per-repo `policy_file` and `baseline_file` override the global ones entirely —
they are not merged. A repo with neither uses the global files.

`demo: true` marks a repo that visitors may push to without a token. It is
accepted only with `demo.enabled: true`; see [Demo mode](#demo-mode).

---

## Demo mode

Demo mode turns the gateway into a public "try to leak a secret" instance:
anyone can push to a marked repo without a token. It is off by default and is
meant for a separate, disposable instance, never one that holds real
repositories. Running it is covered in [the demo guide](demo.md); the shipped
config is [`deploy/demo/gateway.yaml`](../deploy/demo/gateway.yaml).

```yaml
demo:
  enabled: true
  public_url: https://gateway.example.com
  reset_interval: 6h
  reset_wait: 10m
  caps:
    max_push_bytes: 5242880          # 5 MiB
    pushes_per_ip_per_minute: 6
    push_burst: 3
    decisions_per_ip_per_minute: 10
    max_held_pushes: 50
    max_upstream_refs: 200
    feed_max_streams: 100
    feed_streams_per_ip: 3
    tamper_per_ip_per_minute: 10
    tamper_max_log_bytes: 2097152    # 2 MiB

repos:
  demo/playground:
    url: /data/upstream/playground.git   # a local path inside data_dir
    demo: true
```

| Setting | Default | Notes |
|---|---|---|
| `demo.enabled` | `false` | Turns demo mode on. Nothing else in the block has any effect without it. |
| `demo.public_url` | *(none)* | Required when enabled. The `https://host[:port]` visitors use, with no path (one trailing `/` is allowed). It appears in the push snippets on the landing page, and the public approve/reject forms must carry an `Origin` header equal to it. |
| `demo.reset_interval` | `6h` | How often the demo is wiped. At least `1m`. Resets fall on UTC multiples of the interval since the Unix epoch (`6h` is 00:00, 06:00, 12:00 and 18:00 UTC), not on a count from process start. |
| `demo.reset_wait` | `10m` | How long a reset waits for pushes, decisions and forwards in flight before giving up. Must be positive. If it times out nothing is wiped, and a scheduled reset is retried at the next boundary. |
| `demo.caps.max_push_bytes` | `5242880` (5 MiB) | Largest push into a demo repo, token holders included. The smaller of this and `scan.max_push_bytes` applies. At most 100 MiB, Cloudflare's request body limit. |
| `demo.caps.pushes_per_ip_per_minute` | `6` | Sustained push rate per anonymous visitor (the salted hash, not the address). Excess gets `429` with `Retry-After`. |
| `demo.caps.push_burst` | `3` | Pushes one anonymous visitor may make back to back. |
| `demo.caps.decisions_per_ip_per_minute` | `10` | Approve and reject posts per visitor on the public pages, in any 60 seconds. |
| `demo.caps.max_held_pushes` | `50` | Pending holds across the demo repos. When reached, every push into a demo repo is refused until the next reset. |
| `demo.caps.max_upstream_refs` | `200` | Branches across the demo upstreams. A push that would exceed it is refused with "demo is full". |
| `demo.caps.feed_max_streams` | `100` | Open live-feed streams (`GET /demo/events`) across all visitors. When reached, a new stream gets `503` with `Retry-After: 30`. |
| `demo.caps.feed_streams_per_ip` | `3` | Open live-feed streams per visitor (the salted hash). Must not exceed `feed_max_streams`. Excess gets the same `503`. |
| `demo.caps.tamper_per_ip_per_minute` | `10` | Tamper posts (`POST /demo/audit/tamper`) per visitor (the salted hash), in any 60 seconds. Excess gets `429` with `Retry-After`. |
| `demo.caps.tamper_max_log_bytes` | `2097152` (2 MiB) | Largest audit log the tamper page copies into memory. Between 64 KiB and 4 MiB (the audit reader's longest line). A larger log gets a plain message instead of the page, until the next reset. Each tamper request holds up to two copies, and four run at once, so memory is bounded by about 4 x 2 x this value. |
| `repos.<name>.demo` | `false` | Marks a repo visitors may push to. Requires `demo.enabled`. |

Every `demo.caps` value must be greater than zero, `feed_streams_per_ip`
must not exceed `feed_max_streams`, and `tamper_max_log_bytes` must be between
65536 and 4194304.

### Startup rails

With `demo.enabled: true` the gateway refuses to start, and `gateway demo
reset` refuses to run, unless every rail below holds. Each error starts with
`demo:`. The first group is checked when the config loads; the second against
the disk by `demo.CheckStartup`, at `serve` and `demo reset`.

| Rail | Error |
|---|---|
| `demo.public_url` is set | `demo: demo.public_url is required` |
| `demo.public_url` is an https origin | `demo: demo.public_url "..." must be an https origin` (or `demo: demo.public_url: ...` for a malformed one) |
| `demo.reset_interval` is at least a minute | `demo: demo.reset_interval must be at least 1m` |
| `demo.reset_wait` is positive | `demo: demo.reset_wait must be positive` |
| every `demo.caps` value is positive | `demo: every demo.caps value must be greater than zero` |
| `feed_streams_per_ip` is at most `feed_max_streams` | `demo: demo.caps.feed_streams_per_ip N exceeds demo.caps.feed_max_streams M` |
| `max_push_bytes` is at most 100 MiB | `demo: demo.caps.max_push_bytes N exceeds 100 MiB, Cloudflare's request body limit` |
| `tamper_max_log_bytes` is between 64 KiB and 4 MiB | `demo: demo.caps.tamper_max_log_bytes N must be between 65536 and 4194304` |
| no `scan.verify` provider is enabled | `demo: scan.verify.<github\|slack\|aws>.enabled must be false: ...` |
| `admin_listen` is empty or loopback | `demo: admin_listen "..." must be empty or a loopback address` |
| no upstream SSH key or known_hosts file | `demo: upstream.ssh_key_path and upstream.known_hosts_path must be empty: ...` |
| at least one repo has `demo: true` | `demo: at least one repo must set demo: true` |
| every repo (not only demo repos) is a plain path or `file://` path, not a network remote | `demo: repo "<name>": url "..." must be a local path or file:// URL, not a network remote` (also: `... must be a local path, not a remote host`, `... looks like an scp-style remote`) |
| every repo path is strictly inside `data_dir` | `demo: repo "<name>": url "..." must be a local path strictly inside data_dir (...)` |
| the same after symlinks are resolved (disk) | `demo: repo "<name>": ... resolves to ..., outside data_dir ...` |
| an existing upstream is a bare git repository (disk); a missing one is created empty | `demo: repo "<name>": ... is not a bare git repository` (or `... is not a directory`) |

`serve` also refuses to start when a user named `demo-visitor` exists and is
enabled (`demo: user "demo-visitor" exists and is enabled; it is reserved ...`).
That user is created disabled at first start; anonymous pushes and public
decisions are recorded against it, with the visitor hash as the audit actor.

Outside demo mode the only demo rule is that `demo: true` on a repo without
`demo.enabled` is refused (`repos.<name>.demo requires demo.enabled`), so a
half-configured demo cannot run as an ordinary gateway.

### What demo mode changes

- **Anonymous pushes.** A request with no credentials to a repo marked
  `demo: true` is an anonymous visitor with the `push` scope on the demo repos
  only. Credentials, when presented, are checked as always. Every other repo
  still answers `401`.
- **`try/*` only.** Every push into a demo repo, token holders included, may
  only create or move `refs/heads/try/<name>` (`[A-Za-z0-9._-]`, up to 64
  characters). Deletions and other refs are refused with a `remote:` message.
  The caps above apply to token holders too. Non-demo repos are unchanged.
- **Scheduled reset.** On every UTC multiple of `reset_interval` (and on
  `gateway demo reset`) the held pushes, queued forwards, quarantine repos,
  reports and demo upstreams are wiped and the audit chain restarts. Users and
  tokens are kept. Dashboard sessions end and visitor state is replaced.
- **Hashed visitor identity.** In logs, the audit log and the database a
  visitor is `demo-visitor:<16 hex chars>`, a salted hash, never the address.
  The salt is in memory only and changes at every reset and restart.
- **Public pages.** The public listener serves a landing page, the held
  pushes (decidable by anyone, with a note), what reached the upstream, and the
  audit chain, where a visitor can tamper with a copy of the log in memory (see
  [the demo guide](demo.md#tamper-with-the-audit-log)). The
  landing page also shows a read-only live feed of verdicts, fed by one script
  and a server-sent events stream (see [the demo guide](demo.md#live-feed)).
  Any other path there is a 404. These pages exist only in demo mode.

`gateway demo reset -config <file>` runs a reset by hand, against a running or
stopped gateway; it refuses unless demo mode is enabled and the disk rails
hold. Operations, the exact public routes and the privacy details are in
[the demo guide](demo.md).

---

## Validation at startup

Everything checkable is validated when the gateway starts, not when someone
pushes:

- the policy file and every per-repo policy parse and are internally
  consistent, including the `secrets:` section (`on_skip`, `max_file_bytes`,
  `skip_globs`)
- every baseline parses, and no entry matches everything
- the deploy key exists and is not group-readable
- a warning (not an error) when `ssh_key_path` is set without `known_hosts_path`
- `admin_listen` differs from `listen`
- repo names are unique once flattened to a mirror directory (`acme/api` and
  `acme_api` collide), and no repo key ends in `.git`
- `upstream.fetch_timeout` is positive and the `limits` counts are not
  negative
- `audit.anchor_interval` is not negative
- `dashboard.session_ttl` is positive and `dashboard.origin` is empty or a bare
  `http(s)://host[:port]` origin
- `dashboard.login_limit` and `limits.auth_failures` each satisfy their rules
  (`free_attempts` and `max_tracked_ips` at least 1, `base_delay` positive,
  `max_delay` at least `base_delay`, `forget_after` at least `max_delay`,
  `global_failures_per_minute` not negative)
- `server.shutdown_timeout` is not negative
- `server.trusted_proxies` entries are valid CIDRs with no host bits set, not
  `/0`, not IPv4-mapped and not empty, and `server.client_ip_header` is a valid
  header name other than `X-Forwarded-For`
- `repos.<name>.demo` is set only with `demo.enabled`, and with it every
  [demo rail](#startup-rails) holds
- unknown YAML keys are an error, so a typo is caught rather than ignored

A typo in one team's policy file **stops the gateway coming up**, where an
operator sees it immediately, rather than surfacing weeks later as a failed
push for that team alone.

Lapsed baseline entries are logged as warnings at startup — the finding is
about to come back, and somebody has to decide again.

Validate a policy without starting anything:

```sh
gateway policy -check configs/policy.example.yaml
```

---

## See also

- [Policy and baselines](policy.md)
- [Operations](operations.md) — deployment, metrics, backups
- [Scanners](scanners.md)
