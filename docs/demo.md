# The public demo

A "try to leak a secret" site: <https://gateway.bibektripathy.com>. This is
the runbook for running it. It is a separate gateway instance, with its own
container, volume and config, in [`deploy/demo/`](../deploy/demo/).

- [What it is](#what-it-is)
- [Threat model and safety rails](#threat-model-and-safety-rails)
- [Bring-up with Dockge](#bring-up-with-dockge)
- [Routing: cloudflared](#routing-cloudflared)
- [Outer rate limit: Cloudflare WAF](#outer-rate-limit-cloudflare-waf)
- [trusted_proxies and the shared network](#trusted_proxies-and-the-shared-network)
- [Watching it](#watching-it)
- [Resetting by hand](#resetting-by-hand)
- [Privacy](#privacy)
- [Resource limits](#resource-limits)
- [Known limits](#known-limits)
- [Upgrading and tearing down](#upgrading-and-tearing-down)

---

## What it is

Anyone can `git push` to the gateway without a token, into one repository
(`demo/playground`), on branches named `try/<something>`. The gateway scans
the push like any other. The landing page at `/` offers three pushes to try:

| Push | Finding | Policy result |
|---|---|---|
| A clean commit | none | **released**: the commit reaches the demo's upstream repository |
| AWS's documented example access key id | `aws-access-key-id` | **held**: waits for a decision |
| AWS's documented example secret access key, written as an assignment | `aws-secret-access-key` | **blocked**: refused with a `remote:` message |

The values are on the landing page; they are AWS's own published examples and
grant nothing. The mapping lives in
[`deploy/demo/policy.yaml`](../deploy/demo/policy.yaml). A push with both
values is blocked, because the strictest matching rule wins.

What a visitor can do:

- **Push** with the snippets from the landing page. Only `refs/heads/try/*`
  is accepted; any other ref is refused with a message.
- **Approve or reject held pushes** at `/demo/holds`. The hold page shows the
  masked findings (severity, rule, where, what) and an approve and a reject
  form. It does **not** show the commit list that the admin dashboard shows.
  A note is required, as in the real dashboard, and a note that looks like a
  credential is refused (the page shows the rule and a redacted excerpt, and
  the note is not echoed back). An approved push is forwarded to the demo
  upstream.
- **See what reached the upstream** at `/demo/upstream`: for each branch, the
  short SHA, the commit time (UTC), the subject masked and cut to 72
  characters, and the author's initials (up to three; no name, no email).
  When nothing has been released the page says so.

The public listener serves exactly these routes, and everything else is a
404, whatever the method:

| Route | What |
|---|---|
| `GET /` | the landing page |
| `GET /static/demo.css` | its stylesheet |
| `GET /demo/holds` | held pushes of the demo repos, pending first, at most 200 |
| `GET /demo/holds/{id}` | one hold |
| `POST /demo/holds/{id}/approve`, `.../reject` | a decision, with a required note |
| `GET /demo/upstream` | what reached the upstream |
| the git endpoints | `info/refs` and `git-receive-pack` under `/<repo>.git/` (not `git-upload-pack`) |

That includes `/metrics`, `/healthz`, `/readyz`, `/api/` and `/dashboard/`.
A hold that belongs to a non-demo repo is a 404 too, the same as an unknown
id. The pages are server-rendered with no JavaScript. Their CSP is
`default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self';
frame-ancestors 'none'; base-uri 'none'`, and every dynamic page is checked for
credential-shaped text before it is sent (a page that trips the check is
replaced by a fixed error).

**Public forms.** A decision form carries a CSRF token: the `demo_csrf` cookie
(`Secure`, `HttpOnly`, `SameSite=Strict`, path `/demo/`) plus a hidden field
holding its HMAC under a key that exists only in memory and is replaced at
every reset. The post must also carry an `Origin` header equal to
`demo.public_url`'s origin. A wrong or missing `Origin` is a 403. A missing or
wrong token is a 403 too, with "This form is missing its security token or is
out of date (the demo may have been reset). Reload the page and try again."
So a form opened before a reset fails with that 403 and works after a reload.

**What is wiped, and when.** Every 6 hours on UTC boundaries (00:00, 06:00,
12:00, 18:00) and on `gateway demo reset` ([below](#resetting-by-hand)), the
demo deletes every held push and pending forward, the quarantine repos and
reports, and the upstream repository (recreated empty), and restarts the
audit chain. Users and tokens are kept. The landing page shows the next reset
time. A hold that nobody reviews is also reclaimed by `hold_expiry`, which is
set to the reset interval.

---

## Threat model and safety rails

Anyone on the internet can send this instance arbitrary git data and
arbitrary text. The aim is that the worst outcome is a broken demo that the
next reset (or a container restart) clears, never a connection into
something real.

Demo mode (`demo.enabled: true`) **refuses to start** unless all of these
hold. The refusals come from `internal/config` (at load) and `internal/demo`
(on disk); each error starts with `demo:` (the full list is in
[Configuration](configuration.md#startup-rails)):

| Rail | Error prefix |
|---|---|
| Every repo URL is a plain path or `file://` path strictly inside `data_dir`, not a network remote | `demo: repo "<name>": url ... must be a local path strictly inside data_dir` (and `... must be a local path or file:// URL, not a network remote`) |
| The same, after symlinks are resolved | `demo: repo "<name>": ... resolves to ..., outside data_dir` |
| Each upstream is a bare git repository (a missing one is created) | `demo: repo "<name>": ... is not a bare git repository` |
| No `scan.verify` provider is on, so a visitor's secret is never sent to GitHub, Slack or AWS | `demo: scan.verify.<provider>.enabled must be false` |
| `admin_listen` is loopback or empty | `demo: admin_listen "..." must be empty or a loopback address` |
| No upstream SSH key or known_hosts file is configured | `demo: upstream.ssh_key_path and upstream.known_hosts_path must be empty` |
| At least one repo is marked `demo: true` | `demo: at least one repo must set demo: true` |
| Public URL is https, `reset_interval` is at least 1m, `reset_wait` is positive, caps are positive and `max_push_bytes` is at most Cloudflare's 100 MiB | `demo: demo.public_url ...`, `demo: demo.reset_interval must be at least 1m`, `demo: demo.reset_wait must be positive`, `demo: every demo.caps value must be greater than zero`, `demo: demo.caps.max_push_bytes ...` |
| No enabled user named `demo-visitor` exists (checked by `serve`) | `demo: user "demo-visitor" exists and is enabled; it is reserved ...` |

A repo marked `demo: true` without `demo.enabled` is refused too
(`repos.<name>.demo requires demo.enabled`), so a half configured demo cannot
run as an ordinary gateway.

`demo-visitor` is a reserved user, created disabled at first start. Anonymous
pushes and public decisions are recorded against it (held pushes need a user
row), with the visitor's hash as the audit actor. No token can authenticate as
it, which is why `serve` refuses to start if an enabled user of that name
exists.

What a visitor can reach: the public listener only (the landing page, the
holds and upstream pages, the git endpoints), and only the demo repository. What they
cannot reach: any network host (nothing is verified or forwarded outside the
container), the admin listener, the dashboard, tokens, or the host. The
container has no published ports, a read-only filesystem, no capabilities and
hard CPU, memory and process limits ([below](#resource-limits)).

The remaining exposure is the gateway's own code parsing git objects and file
contents from strangers. That is the reason for the container hardening and
the reset, and a reason not to run it next to anything you care about.

---

## Bring-up with Dockge

1. Copy or link [`deploy/demo/`](../deploy/demo/) into Dockge's stacks
   directory as `gateway-demo/` (or point Dockge at it). The compose file
   builds from the repository root (`context: ../..`), so keep the directory
   inside a checkout of this repository, or switch to the commented `image:`
   line once an image with demo mode is published (images appear on a `v*` tag
   or a push to `main`, see [Tags](operations.md#tags)).
2. Set `CLOUDFLARED_NETWORK` to the name of the docker network cloudflared is
   attached to (the stack's `.env` in Dockge). The default is `cloudflared`.
   The network must already exist: it is declared `external`.
3. Edit `gateway.yaml`: replace the placeholder `server.trusted_proxies`
   ([how](#trusted_proxies-and-the-shared-network)).
4. Deploy. The first start creates the bare upstream at
   `/data/upstream/playground.git` inside the `gateway-demo-data` volume.
5. Route the hostname ([next section](#routing-cloudflared)).

Without Dockge: `CLOUDFLARED_NETWORK=<net> docker compose -f deploy/demo/compose.yaml up -d --build`.

Check it: `docker ps` shows `gateway-demo` as `healthy` (the healthcheck is
the container calling its own loopback `/healthz`), and
`docker port gateway-demo` prints nothing.

---

## Routing: cloudflared

The whole hostname goes to the **public listener**. The admin listener is
never routed: it is bound to `127.0.0.1` inside the container, so the tunnel
could not reach it even by mistake.

**Tunnel managed by `config.yml`:**

```yaml
ingress:
  - hostname: gateway.bibektripathy.com
    service: http://gateway-demo:8080
  # ...your other hostnames...

  # The catch-all must be last.
  - service: http_status:404
```

`gateway-demo` resolves because cloudflared and the demo share a docker
network, where container names are DNS names. Restart cloudflared after
editing.

**Tunnel managed from the dashboard (token):** Zero Trust, Networks, Tunnels,
pick the tunnel, Public hostname (the menu names move around), add:

| Field | Value |
|---|---|
| Subdomain / Domain | `gateway` / `bibektripathy.com` |
| Path | *(empty)* |
| Type | `HTTP` |
| URL | `gateway-demo:8080` |

The dashboard also creates the DNS record. Check it from outside:
`https://gateway.bibektripathy.com/` loads the landing page and
`https://gateway.bibektripathy.com/metrics` is a 404.

---

## Outer rate limit: Cloudflare WAF

The gateway limits each visitor itself (`demo.caps`, the push limiter, the
decision limiter). Those limits run on the laptop, so put a cheaper layer in
front of them, in Cloudflare: Security, WAF, Rate limiting rules, create a
rule.

| Field | Suggested value |
|---|---|
| Expression | `(http.host eq "gateway.bibektripathy.com")` |
| Characteristics | IP |
| Requests / period | 20 requests per 10 seconds |
| Action | Block |
| Duration | 10 seconds |

A git push is several requests (an `info/refs` GET and a `git-receive-pack`
POST, plus a probe), and the landing page loads its CSS, so leave room. If
your plan allows a second rule, a stricter one for pushes can use
`(http.host eq "gateway.bibektripathy.com" and http.request.method eq "POST")`
with a lower threshold.

Limits to expect (as of writing; check the current Cloudflare docs): the free
plan allows one rate limiting rule, with a 10-second period and a 10-second
block. That is why the gateway's own per-visitor limits are the inner layer
and must stay on. A visitor blocked by the WAF never reaches the gateway, so
they see Cloudflare's error page, not the gateway's messages.

---

## trusted_proxies and the shared network

The gateway attributes every request to a client address for its per-visitor
limits. Behind cloudflared, the TCP peer is always cloudflared, so it reads
`CF-Connecting-IP`, but only when the peer is inside `server.trusted_proxies`.

`deploy/demo/gateway.yaml` ships `172.30.0.0/24` as a **placeholder**. Replace
it with the shared network's subnet:

```sh
docker network inspect <net> -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}'
```

Why this matters: every container on that network can open a connection to
`gateway-demo:8080` and send its own `CF-Connecting-IP`. If the whole subnet
is trusted, any of them can pose as any visitor, and so reset anyone's limits
or use another visitor's identity. If the list is wrong the other way (the
real subnet is not trusted), the header is ignored and every visitor shares
cloudflared's address, so one visitor exhausts the limits for everyone.

So keep that network to **cloudflared and the demo only**. If other stacks
share it, give cloudflared a fixed address and trust only that:

```yaml
# in cloudflared's own compose file
networks:
  cloudflared:
    ipv4_address: 172.30.0.2
```

```yaml
# deploy/demo/gateway.yaml
server:
  trusted_proxies: ["172.30.0.2/32"]
```

(this needs the network to have a fixed `ipam` subnet).

---

## Watching it

**Logs.** `docker logs -f gateway-demo`. They are JSON, one object per line.
A visitor appears as `client_ip=demo-visitor:<hash>`, never a raw address;
the hash changes at every reset ([Privacy](#privacy)). The proxy appears as
`peer`.

**Audit log.** The hash chain covers the current reset cycle:

```sh
docker exec gateway-demo gateway audit -verify -config /etc/gateway/gateway.yaml
# audit log intact: N entries verified
```

**Metrics.** The admin listener is on loopback inside the container, so the
way in is from inside it:

```sh
docker exec gateway-demo wget -qO- http://127.0.0.1:9090/metrics
```

**The admin dashboard is effectively unreachable, on purpose.** Publishing
`127.0.0.1:9090:9090` on the host does not help: Docker forwards to the
container's network address, not to its loopback, and the rails forbid binding
`admin_listen` anywhere else in demo mode. Binding it to `0.0.0.0` would
need `dashboard.allow_remote` and removing the rail, which is exactly what the
rail exists to stop. The trade-off is deliberate. Visitors review holds on
the public page, the owner reads logs and metrics through `docker exec`, and
no browser path leads to the admin API. If you want the dashboard against
demo-like data, run a separate, non-demo gateway locally.

---

## Resetting by hand

```sh
docker exec gateway-demo gateway demo reset -config /etc/gateway/gateway.yaml
```

It refuses unless demo mode is on and the startup checks pass, then wipes
what [the schedule wipes](#what-it-is) and prints what it removed:

```text
demo reset complete
  removed:      2 held pushes, 1 queued forwards
  audit chain:  replaced 14 entries (head 3f9c…)
  upstream:     recreated /data/upstream/playground.git
  epoch:        8d41…
  next reset:   2026-12-06T18:00:00Z
```

The head hash (64 hex characters) and the epoch (32) are shortened here; there
is one `upstream:` line per demo repo.

It does not move the schedule: the next scheduled reset still happens on its
UTC boundary.

A push in flight finishes first. The reset waits for it (up to
`demo.reset_wait`, 10 minutes by default; if that times out nothing is wiped).
While it waits and while it works, which takes seconds, new pushes get
**503** with `Retry-After: 60` ("demo is resetting; try again in a minute"),
and so does an approve or reject post on the public pages (a page titled
"Resetting"). The read-only pages (landing, holds list, upstream) are not
gated and keep answering. The running server notices a reset made from the CLI within about
two seconds.

---

## Privacy

- A visitor's address is replaced by `demo-visitor:<16 hex chars>`: the first
  16 hex characters of an HMAC-SHA256 of the address (IPv6 grouped by /64,
  IPv4-mapped IPv6 as IPv4) under a random 32-byte salt. The salt lives only in
  the server's memory. It is replaced at every reset and every restart, so a
  hash cannot be linked across resets, and it cannot be reversed without the
  salt. The same hash keys the push and decision rate limits.
- The audit log, the database and the gateway's own logs never contain a raw
  visitor address. That is tested by searching the data directory and the
  captured logs.
- What is **outside** the gateway's control: Cloudflare sees every request
  and keeps its own logs, and cloudflared and docker's own logs may hold
  addresses or paths. Commit text and file contents a visitor pushes are
  stored (masked where displayed) until the next reset.

---

## Resource limits

| Limit | Value | Why |
|---|---|---|
| `cpus` | `1.0` | The host is a laptop with a thermal-shutdown history; scanning is CPU-bound |
| `mem_limit` / `memswap_limit` | `512m` / `512m` | Hard ceiling, and no swap beyond it |
| `pids_limit` | `256` | Bounds git and scanner processes |
| `scan.workers` | `1` | One scanner at a time |
| `scan.timeout` | `60s` | A push cannot occupy the CPU for long |
| `limits.max_concurrent_pushes` | `2` | Extra pushes wait out a 503 |
| `demo.caps.pushes_per_ip_per_minute`, `push_burst` | `6`, `3` | Per visitor (the salted hash), anonymous pushes only |
| `limits.pushes_per_minute`, `push_burst` | `30`, `10` | Per user name; an anonymous visitor's name is their hash, so this is per visitor too, not shared |
| `demo.caps.max_push_bytes`, `scan.max_push_bytes` | 5 MiB | Small, and far under Cloudflare's 100 MB |
| `tmpfs` | 64 MB each | `/tmp` and `HOME` cannot grow |
| logging | 5 x 10 MB | Logs cannot fill the disk |

What a visitor sees when a limit trips:

| Situation | Response |
|---|---|
| Too many pushes from one visitor | `429`, with `Retry-After` |
| Too many approve/reject calls | `429`, with `Retry-After`, on the page |
| Gateway busy (`max_concurrent_pushes`) | `503`, with `Retry-After` |
| Push over the size cap | `413` |
| Reset in progress | `503`, with `Retry-After: 60`: "demo is resetting; try again in a minute" (pushes, and approve/reject posts) |
| Too many holds or refs | refused with `remote:` "demo is full, next reset at <time>" |
| A ref outside `try/*` | refused with a `remote:` message |

Over HTTP, git shows only "RPC failed; HTTP nnn" for 413, 429 and 503. The
messages with words ("demo is full", "only try/*") are produced inside the
push, so they reach the terminal as `remote:` lines.

---

## Known limits

- **Cloudflare's request body limit is 100 MB** on most plans. The demo caps
  pushes at 5 MiB, far below it, and refuses to start with a larger cap.
- **Audit anchors do not survive a reset.** The new chain's first entry
  (verdict `demo-reset`, actor `system`) records the old chain's entry count
  and head hash, but anchors published before the reset no longer match the
  new chain. Verify with `audit -verify` without `-anchors`, or discard older
  anchors at each reset.
- **Admin dashboard sessions end at every reset**, as do visitors' CSRF keys
  and rate-limit state.
- **A reset missed while the process was down is not made up.** At startup
  the demo resets only if it has never run (no epoch file under
  `data_dir/demo`). After that it waits for the next UTC boundary, so a
  restart across a boundary leaves the old state in place until then (held
  pushes are still reclaimed by `hold_expiry`).
- **The public hold page does not list commits.** Only the findings and the
  decision forms; the commit list is in the admin dashboard, which visitors
  cannot reach.
- **The admin dashboard is not reachable** ([above](#watching-it)).
- It is one container on one laptop: a power or thermal event takes it down,
  and `restart: unless-stopped` brings it back with its data.

---

## Upgrading and tearing down

Upgrade: pull the repository, then `docker compose up -d --build` in the
stack (or change the image tag). The volume survives, and the demo state is
disposable anyway, so there is no migration step beyond what the gateway does
itself ([Upgrading](operations.md#upgrading)).

Tear down: `docker compose -f deploy/demo/compose.yaml down` stops it and keeps
the volume. `docker compose -f deploy/demo/compose.yaml down -v` also deletes
`gateway-demo-data`, which is the demo's volume only (the external network and
any other stack's volumes are untouched). Remove the cloudflared ingress rule
and the WAF rule as well.

See also: [Running behind a reverse proxy](operations.md#running-behind-a-reverse-proxy),
[Audit log](operations.md#audit-log), [Configuration](configuration.md).
