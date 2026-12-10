# The public demo

A "try to leak a secret" site: <https://secopspipeline.bibektripathy.com>. This is
the runbook for running it. It is a separate gateway instance, with its own
container, volume and config, in [`deploy/demo/`](../deploy/demo/).

- [What it is](#what-it-is)
- [Live feed](#live-feed)
  - [What a visitor sees](#what-a-visitor-sees)
  - [What an event contains](#what-an-event-contains)
  - [Behaviour](#behaviour)
  - [Limits](#limits)
  - [SSE through Cloudflare Tunnel](#sse-through-cloudflare-tunnel)
  - [Troubleshooting the live feed](#troubleshooting-the-live-feed)
- [Tamper with the audit log](#tamper-with-the-audit-log)
  - [What a visitor sees](#what-a-visitor-sees-1)
  - [What the tamper form does](#what-the-tamper-form-does)
  - [The anchor story](#the-anchor-story)
  - [Limits](#limits-1)
  - [Troubleshooting the audit page](#troubleshooting-the-audit-page)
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
- **Watch the live feed** on the landing page: a read-only list of the
  gateway's recent verdicts ([Live feed](#live-feed)).
- **Tamper with the audit log** at `/demo/audit`: see the latest entries as a
  chain of linked blocks, and edit a copy of the log in memory to watch the
  verifier catch it, or fail to ([Tamper with the audit log](#tamper-with-the-audit-log)).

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
| `GET /demo/audit` | the latest 30 audit entries as linked blocks, the real chain's verdict and the anchor line ([Tamper with the audit log](#tamper-with-the-audit-log)) |
| `POST /demo/audit/tamper` | edit a copy of the log in memory and verify it; the real log is never written |
| `GET /static/feed.js` | the landing page's feed script, the only script on the site |
| `GET /demo/events` | the [live feed](#live-feed), as server-sent events |
| the git endpoints | `info/refs` and `git-receive-pack` under `/<repo>.git/` (not `git-upload-pack`) |

That includes `/metrics`, `/healthz`, `/readyz`, `/api/` and `/dashboard/`.
A hold that belongs to a non-demo repo is a 404 too, the same as an unknown
id. Apart from the landing page's feed script, the pages are server-rendered
with no JavaScript. Their CSP is `default-src 'none'; style-src 'self';
img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
and every dynamic page is checked for credential-shaped text before it is sent
(a page that trips the check is replaced by a fixed error). The landing page
has its own CSP, `default-src 'none'; script-src 'self'; connect-src 'self';
style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none';
base-uri 'none'; require-trusted-types-for 'script'`, which is what lets the
feed script open its stream. The event stream itself keeps the CSP above.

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

## Live feed

The landing page shows a live list of what the gateway just did: pushes that
were released, blocked or held, and decisions on held pushes. The feed only
reads the audit log. A visitor cannot change anything through it.

### What a visitor sees

The feed polls the audit log every 500 ms. Each entry whose verdict is
`release`, `block`, `hold`, `approved`, `rejected` or `expired` becomes one
event, of type `released`, `blocked`, `held`, `approved`, `rejected` or
`expired`. Other verdicts (forwarded pushes, forward failures, demo resets)
make no event.

The page keeps the 20 newest events, newest first. Each line reads as the rule
label from the landing page's own list (the first rule, then "and N more"),
the outcome and a relative time, for example `<rule> · blocked · 2 min ago`.
A push with no rules reads "A push was released", or "A push · blocked" (or
"A push · held for review"). The times refresh every 5 seconds. The line next to the heading says "Live",
"Reconnecting…" (the browser is retrying by itself) or "Live feed unavailable;
retrying in 30s" (the server or a proxy refused the stream; the page tries
again on its own). Without JavaScript the list stays empty, and a notice says the
feed needs it.

### What an event contains

An event is a JSON object with exactly four keys. For example (the values are
illustrative):

```json
{"type":"held","rules":["aws-access-key-id"],"severity":{"high":1},"time":"2026-12-07T10:00:00Z"}
```

- `type`: one of the six types above.
- `rules`: the sorted, unique ids of the push's unsuppressed SARIF findings
  whose rule id is on the allowlist below. Empty when the report is not
  readable, or is still missing after 2 seconds.
- `severity`: the number of unsuppressed findings at each severity (`info`,
  `low`, `medium`, `high`, `critical`). These counts are not filtered by the
  allowlist.
- `time`: the audit entry's time, in UTC, to the second.

Rule ids and severities come from the push's report, not from the audit entry.

An event **never** contains:

- secret material, not even masked: no matched text, no excerpt, no partial
  value or hash of a finding;
- a visitor hash, or any address;
- a note or a reason, from a scan or from a hold decision;
- a ref, branch, repository name, push id, author, commit text or path.

**Allowlist.** A rule id reaches an event only if the scanners compiled into
this binary can emit it: the secrets and IaC default rules, the three signature
ids (`commit-signature-invalid`, `commit-signature-untrusted`,
`commit-unsigned`), the three `*.skipped` notices, and dependency advisory ids
in four strict shapes (`GHSA-`, `CVE-`, `GO-` and `PYSEC-`). Any other id is
dropped. The list is in [`internal/demo/feed/rules.go`](../internal/demo/feed/rules.go).

**Credential guard.** Every encoded event goes through the gateway's response
scanner before it is sent. If the scanner finds a credential, the event is
dropped for every stream, and the error log `feed event dropped by the
credential guard` names the rules that matched. This is a backstop: the four
keys above should never hold a credential.

### Behaviour

- **On connect**, a visitor gets the last 20 events, oldest first.
- **Resume.** The browser sends `Last-Event-ID` when it reconnects. Event ids
  are `<tag>.<n>`, where `<tag>` is the first 8 hex characters of the demo
  epoch and `<n>` is the feed's sequence number. If the id is from the current
  epoch and its event is still in the in-memory ring (200 events), the stream
  sends the events after it. Otherwise it sends a `reset` event, then the last
  20 events.
- **At a demo reset**, scheduled or `gateway demo reset`, the feed starts over:
  a new epoch, an empty ring, and a `reset` event (`id: <tag>.0`, data `{}`) to
  every open stream. The page empties its list and says "The demo was just
  reset."
- **After a gateway restart**, the feed reads the audit log from its start, so
  the ring refills with the events of the current cycle. Their ids do not
  change, so a resume still works within the same epoch.
- **Heartbeats.** Every open stream gets a `: hb` comment line every 15 seconds,
  whether or not events are flowing. It is not an event, and the page ignores it.
- **Reconnect.** The server sends `retry: 5000`, so a dropped stream reconnects
  after 5 seconds.
- **Shutdown.** The gateway closes every stream before it shuts its servers down.

### Limits

| Limit | Default | Setting |
|---|---|---|
| Open streams, all visitors | `100` | `demo.caps.feed_max_streams` |
| Open streams per visitor | `3` | `demo.caps.feed_streams_per_ip` |

A stream over either limit gets `503` with `Retry-After: 30` and the body
`live feed is full, try again shortly`. The per-visitor count uses the same
salted visitor key as the other demo limits. A refusal is not logged.

Each stream holds a buffer of 32 events. A stream that falls that far behind is
closed, rather than being allowed to hold events back for everyone else. This is
not logged either. The browser reconnects after 5 seconds and resumes if its
last id is still in the ring.

### SSE through Cloudflare Tunnel

The live feed has been checked through the real tunnel (December 2026, v0.3.0):
a push from another terminal shows up in the stream as it happens (check 1
below). Run the checks again after changing anything on the Cloudflare side.

On 2026-12-10 a 140-second `curl -N` of `/demo/events` through Cloudflare
also showed a `: hb` line about every 15 seconds and no `Content-Encoding`.
`X-Accel-Buffering` does not come through Cloudflare; the stream is not
buffered without it.

The gateway sends what an event stream needs: `Content-Type:
text/event-stream`, `Cache-Control: no-cache`, `X-Accel-Buffering: no`, a
cleared write deadline, and a heartbeat every 15 seconds. Whether Cloudflare
passes the stream through as written is what the checks below establish.

1. **Headers and first bytes.**

   ```sh
   curl -N -H 'Accept: text/event-stream' https://secopspipeline.bibektripathy.com/demo/events
   ```

   It should print `retry: 5000` at once. Then push from another terminal,
   with the commands from the landing page, and watch the stream. The event
   should arrive within a few seconds: the feed waits up to 2 seconds for the
   scan report, then polls every 500 ms. Events arriving in bursts, or only
   when the connection closes, mean something between the origin and the
   terminal is buffering.

2. **Heartbeat and idle timeout.** With no pushes, leave the command running.
   A `: hb` line should appear every 15 seconds, and the connection should stay
   up well beyond 100 seconds, ideally for several minutes. Cloudflare's proxy
   has an idle timeout for origin responses, which Cloudflare documents as 100
   seconds; the heartbeat keeps bytes moving under it. Confirm the figure in the
   current Cloudflare documentation before relying on it.

3. **WAF rate limit.** The rule in
   [Outer rate limit: Cloudflare WAF](#outer-rate-limit-cloudflare-waf) allows
   20 requests per 10 seconds per IP. A stream is one request, and a stream
   that drops reconnects every 5 seconds, which is 2 requests per 10 seconds.
   A visitor with several tabs open can do more. Either exclude the path from
   that rule, since the gateway caps streams itself:

   ```text
   (http.host eq "secopspipeline.bibektripathy.com" and not http.request.uri.path eq "/demo/events")
   ```

   or keep the rule and check the firewall events log for blocks on
   `/demo/events`.

4. **No buffering transform.** No Compression Rule, Transform Rule or Cache Rule
   should match `/demo/events`. A compression or body transform that buffers
   would hold events back. The headers above do not guarantee that Cloudflare
   leaves the stream alone; check 1 is the real test.

5. **cloudflared.** Nothing in [`deploy/demo/`](../deploy/demo/) or this runbook
   sets a cloudflared option for streaming, and none should be needed. If check
   1 shows buffering, look at the Cloudflare settings in checks 3 and 4 first.

### Troubleshooting the live feed

- **"live feed is full".** The stream was refused with `503`, because either
  `feed_max_streams` or `feed_streams_per_ip` is reached. The page shows
  "Live feed unavailable; retrying in 30s" (the number is 30 to 40, a random
  spread so that clients do not return all at once). `EventSource` does not
  retry a non-`200` response, so the page's script opens a new stream itself and
  the feed comes back by itself once a slot is free; it reloads nothing and
  shows the replayed events once. A `502`, `503` or `530` from a proxy while the
  gateway restarts is handled the same way. The body `live feed is full, try again
  shortly` shows only when `/demo/events` is opened directly. Raise the caps in
  [`demo.caps`](configuration.md#demo-mode) if real use needs it. If the feed is
  full with few visitors, check `server.trusted_proxies`
  ([how](#trusted_proxies-and-the-shared-network)): when `CF-Connecting-IP` is
  ignored, every visitor is keyed by cloudflared's address, so all of them share
  the same three streams.
- **The feed stops after a tampering error.** The gateway logs, at error level,
  `audit log failed verification; the feed stops until the next demo reset`,
  with an `error` attribute that names the break (a hash mismatch, for example).
  It logs this only after a 5-second grace period, so a reset still being written
  is not reported as tampering. After that line no new events reach any page
  until the next reset, scheduled or by hand. The gateway keeps running and
  keeps accepting pushes. Find the break with `docker exec gateway-demo gateway
  audit -verify -config /etc/gateway/gateway.yaml` ([Watching it](#watching-it)).
- **`audit log restarted; waiting for demo reset`** (info). The audit log was
  replaced or shrank, or it broke while the demo's epoch was changing. A reset
  normally follows within seconds, and the page then gets its `reset` event; the
  watcher notices a reset within about 2 seconds. If the line stays, the log
  changed without a demo reset, and the feed waits for the next one.

---

## Tamper with the audit log

`/demo/audit` shows the latest entries of the demo's real audit log as a chain
of linked blocks, says whether the real chain verifies, and lets a visitor try
to tamper with a copy of the log. It is there to show what the hash chain
catches, what it misses, and what an anchor adds. The page has no script, and
its CSP is the default one above.

### What a visitor sees

`GET /demo/audit` lists the latest 30 entries, oldest first. Each is one block
with its sequence number ("Entry 14"), the first 12 hex characters of its
`prev_hash`, the first 12 of its `hash`, its verdict and its time (UTC). The
block of the newest matching anchor is marked "anchored", in words as well as
colour. **Nothing else of an entry is on the page**: no push id, repo, ref,
visitor hash, reasons, revisions or counts. The handler decodes only those four
members (`time`, `verdict`, `prev_hash`, `hash`) from each line, so the rest is
never in memory there.

Above the blocks:

- **A banner from the real verifier**, run on the real log (`audit.VerifyBytes`,
  the code behind `gateway audit -verify`). Green: "Chain verifies: N entries
  since the last demo reset." Red, if the real chain is broken: "The real audit
  log does not verify: entry N, ..." with the kind of failure and the stored and
  recomputed hashes, and never a push id.
- **An anchor line**, with one of these wordings:
  - "Matches the anchor published at T (entry A); entries after A are not
    covered yet."
  - "No anchor has been published since the last demo reset. The gateway
    publishes one every 5m when the log has changed." (the interval is
    `audit.anchor_interval`)
  - "Anchoring is turned off on this gateway (audit.anchor_interval: 0s)."
  - In red: "The real audit log no longer matches the anchor published at T
    (entry A)." ([Troubleshooting](#troubleshooting-the-audit-page))
  - "Published anchors cannot be compared while the chain does not verify."

An empty log says "The audit log is empty: nothing has been recorded since the
last demo reset." A link to the page ("Audit log") is in the navigation of every
page. The page is cached by the log's size and mtime plus the anchors, so
repeated visits do not verify the log again.

### What the tamper form does

The form has an entry (one of the 30 shown), a field to change (`verdict`,
`repo` or `timestamp`), a new value and a mode, and posts to
`POST /demo/audit/tamper`. It is a normal HTML form, usable with the keyboard
alone.

- **It edits a copy, never the log.** The handler reads the log with
  `audit.ReadSnapshot`: read-only, under a shared lock, bounded to the size at
  the moment of the snapshot. The edit happens on that in-memory copy
  (`audit.Rewrite`), and the page says "The real audit log was not touched:
  this is a copy made in memory for your request." Nothing on this path opens
  the log for writing.
- **It runs the real verifier.** The copy is checked with `audit.VerifyBytes`
  and `audit.VerifyAnchorsBytes`, which use the same code as `gateway audit
  -verify` and `-verify -anchors`. The page never computes a hash, and neither
  does the browser: there is no script on the page (the CSP has no
  `script-src`), and the hashes in the result come from the verifier.
- **Fields and values.** Only these three, and nothing else (`actor`, `push_id`,
  `hash`, `prev_hash`, `reasons` and unknown names are refused with "That field
  cannot be edited here. Only verdict, repo and timestamp can be changed."). A
  value is 1 to 64 characters, and then:

  | Field | Rule |
  |---|---|
  | `verdict` | 1 to 32 characters: lower-case letters, digits and hyphens (`^[a-z0-9-]{1,32}$`) |
  | `repo` | 1 to 64 characters: letters, digits, dot, slash, underscore and hyphen (`^[A-Za-z0-9._/-]{1,64}$`) |
  | `timestamp` | RFC 3339, for example `2026-01-02T03:04:05Z`, with a year from 2000 to 2100 |

  A bad value is a 400 with the rule above; the real log is untouched. The
  result page shows the new verdict or the normalised timestamp in the edited
  block. **The repo value is never echoed**, old or new. A repo edit is
  reported as "You changed the repo field of entry N. " before the sentence
  below.
- **Edit one entry** (`mode=edit`). Entry k is rewritten and keeps its stored
  hashes, so the chain breaks there. Block k turns red, is marked "broken", and
  reads "Entry k's contents no longer match its stored hash: stored `<64 hex>`,
  recomputed `<64 hex>`." If the new value equals the stored one, the page says
  "That value is already stored, so nothing changed and the chain still
  verifies."
- **Smarter attacker** (`mode=recompute`). Entries k to the end are re-sealed
  with the package's own hashing, so the rewritten copy verifies on its own and
  the page says so: "The rewritten copy verifies on its own: every later hash
  was recomputed." What happens next depends on the anchors, below.

### The anchor story

The chain alone catches an edit in the middle and nothing more: a rewrite with
every later hash recomputed verifies
([Operations](operations.md#what-the-hash-chain-does-not-protect-against)).
What catches it is an anchor, the head of the log published somewhere the
attacker cannot rewrite ([Anchoring](operations.md#anchoring)). The page is
honest about how far that goes:

- **When anchors exist.** The gateway publishes an anchor at startup and every
  `audit.anchor_interval` (default `5m`; the demo uses the default), and only
  when the head of the log has changed.
- **Which anchors count.** An anchor counts only if it was published since the
  last demo reset (its time is not before entry 1's, the `demo-reset` entry)
  and it matches the real log. Anchors from before a reset describe a chain
  that no longer exists, so the page ignores them.
- **Caught.** If the newest counting anchor is at entry A and the rewritten
  entry k is at or before A, the page marks block A "broken": "Entry A no longer
  has the hash the gateway published at T: published X, now Y."
- **Not caught: the window after the latest anchor.** If k is after A, the
  rewrite is newer than anything published, and the page says: "No published
  anchor covers entry k yet (the newest covers entries up to A); a rewrite
  made before the next anchor is not caught by anchoring." Block k is marked
  "not covered by an anchor". This is the real limit of anchoring: a rewrite of
  entries newer than the latest anchor goes unnoticed until the next one is
  published, and the next anchor then records the rewritten head. The same
  window exists in a real deployment; shorten `audit.anchor_interval` to shrink
  it.
- **No anchor yet.** After a reset there is no anchor until the next publish.
  The page says "The rewritten copy verifies on its own: every later hash was
  recomputed. No anchor has been published since the last demo reset, so
  nothing here can catch this rewrite." With `audit.anchor_interval: 0s` the
  second sentence is "Anchoring is turned off on this gateway
  (audit.anchor_interval: 0s), so nothing here can catch this rewrite."
- **Where the demo reads anchors.** From the gateway process's own record of
  what it published (`audit.RecordingSink`: the newest 32, in memory, kept
  across a reset but ignored if older than it). A real deployment does not do
  that. It ships the gateway's logs off the host and checks the shipped log with
  `gateway audit -verify -anchors exported.log`, which does not trust the
  gateway process. The demo page is a demonstration of the mechanism, not a
  substitute for that check.

### Limits

| Limit | Default | Setting | When it trips |
|---|---|---|---|
| Tamper posts per visitor | `10` per 60 seconds | `demo.caps.tamper_per_ip_per_minute` | `429` with `Retry-After`: "Too many tamper attempts from you in the last minute. Try again shortly." Cleared at every reset. |
| Tamper runs at once, all visitors | `4` | not configurable | `503` with `Retry-After: 5`: "Other visitors are using this page right now. Try again in a few seconds." A visit to `GET /demo/audit` that has to re-verify takes one of the same four slots. |
| Largest log the page copies | 2 MiB | `demo.caps.tamper_max_log_bytes` | "The audit log is larger than this page copies (N bytes, limit M); it is reset every 6h." (`GET`: `200`; `POST`: `503`, titled "Too large"). |
| Form body | 4 KB | not configurable | the form cannot be read: `400` "The form could not be read." |

A tamper post also needs an `Origin` header equal to `demo.public_url`'s origin
(otherwise `403`: "This request did not come from this site, so it was
refused.") and a CSRF token, the same pair as the decision forms (otherwise
`403` with "This form is missing its security token or is out of date (the demo
may have been reset). Reload the page and try again."). The checks run in that
order (after reading the body, which is limited to 4 KB), then the per-visitor
rate limit, the form fields, a free slot, the log size, and last that the entry
is one of the 30 shown ("That entry is not one of the 30 shown; reload the
page."). Each check runs before the next can cost anything. **Every response of both routes**,
the 400, 429 and 503 pages included, goes through the same credential check as
the other pages; a match is replaced by the fixed 500 "This page was withheld
because it would have contained something that looks like a credential."

### Troubleshooting the audit page

- **"Other visitors are using this page right now."** This is the `503` for
  more than four concurrent runs. It clears in seconds (`Retry-After: 5`).
  Persistent `503`s mean the log is large or the host is slow: look at
  `demo.caps.tamper_max_log_bytes` and the CPU limit.
- **"The audit log is larger than this page copies".** The log is over
  `tamper_max_log_bytes`. The next reset (every 6 hours) restarts the chain and
  clears it. Raise the cap only up to 4 MiB, and remember each request holds up
  to two copies.
- **"No anchor has been published since the last demo reset."** Normal for up to
  one anchor interval after a reset: the gateway publishes the next anchor at
  its next tick, when the log has changed (a reset writes a new entry 1, so it
  has). A restart of the gateway clears the in-memory record, but the gateway
  anchors once as it starts. If the line stays for much longer than the
  interval, look for `audit anchoring failed; will retry` in the logs, or
  `audit.anchor_interval: 0s`.
- **"The real audit log no longer matches the anchor published at T (entry A)"**
  (red). The real log changed after the gateway published that anchor. That is
  either real tampering with `audit.jsonl` or a bug, not something a visitor
  did: the tamper form only edits copies. Run `gateway audit -verify` in the
  container ([Watching it](#watching-it)) to see whether the chain itself
  breaks. If it passes, the log was truncated or rewritten with recomputed
  hashes, which only anchors can show: check the shipped log with `gateway audit
  -verify -anchors exported-gateway.log`
  ([Operations](operations.md#anchoring)). Do not reset to make the line go
  away before you have looked.
- **A red banner, "The real audit log does not verify".** The same advice: run
  `gateway audit -verify`. The [live feed](#troubleshooting-the-live-feed) stops
  at the same break.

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
| Public URL is https, `reset_interval` is at least 1m, `reset_wait` is positive, caps are positive, `max_push_bytes` is at most Cloudflare's 100 MiB and `tamper_max_log_bytes` is between 64 KiB and 4 MiB | `demo: demo.public_url ...`, `demo: demo.reset_interval must be at least 1m`, `demo: demo.reset_wait must be positive`, `demo: every demo.caps value must be greater than zero`, `demo: demo.caps.max_push_bytes ...`, `demo: demo.caps.tamper_max_log_bytes N must be between 65536 and 4194304` |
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
holds, upstream and audit pages, the git endpoints), and only the demo repository. What they
cannot reach: any network host (nothing is verified or forwarded outside the
container), the admin listener, the dashboard, tokens, or the host. The
container has no published ports, a read-only filesystem, no capabilities and
hard CPU, memory and process limits ([below](#resource-limits)).

The remaining exposure is the gateway's own code parsing git objects and file
contents from strangers. That is the reason for the container hardening and
the reset, and a reason not to run it next to anything you care about.

---

## Bring-up with Dockge

1. In Dockge, create a stack named `gateway-demo`. Dockge copies a stack into
   its own directory (`/opt/stacks/gateway-demo/`), so a relative build
   context such as `../..` cannot work there. The compose file therefore runs
   the published image (`ghcr.io/bibektripathy/secopspipeline:0.3.1`) and
   has its `build:` block commented out.
2. Put `compose.yaml`, `gateway.yaml` and `policy.yaml` from
   [`deploy/demo/`](../deploy/demo/) into `/opt/stacks/gateway-demo/` (paste
   them into Dockge's editor, or copy the files). For a stricter pin, replace
   the tag with the image digest (`image: ghcr.io/bibektripathy/secopspipeline@sha256:...`),
   which cannot be moved by re-tagging. Images appear on a `v*` tag or a push
   to `main`, see [Tags](operations.md#tags).
3. Set `CLOUDFLARED_NETWORK` to the name of the docker network cloudflared is
   attached to (the stack's `.env` in Dockge). The default is `cloudflared`.
   The network must already exist: it is declared `external`.
4. Edit `gateway.yaml`: replace the placeholder `server.trusted_proxies`
   ([how](#trusted_proxies-and-the-shared-network)).
5. Deploy. The first start creates the bare upstream at
   `/data/upstream/playground.git` inside the `gateway-demo-data` volume.
6. Route the hostname ([next section](#routing-cloudflared)).

Without Dockge, from a checkout of this repository (this builds the image
locally; uncomment the `build:` block in the compose file first):
`CLOUDFLARED_NETWORK=<net> docker compose -f deploy/demo/compose.yaml up -d --build`.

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
  - hostname: secopspipeline.bibektripathy.com
    service: http://gateway-demo:8080
  # ...your other hostnames...

  # The catch-all must be last.
  - service: http_status:404
```

`gateway-demo` resolves because cloudflared and the demo share a docker
network, where container names are DNS names. Restart cloudflared after
editing.

A locally-managed tunnel does not create the DNS record by itself. Create it
once:

```sh
cloudflared tunnel route dns <tunnel> secopspipeline.bibektripathy.com
```

(The dashboard path below creates it automatically.)

**Tunnel managed from the dashboard (token):** Zero Trust, Networks, Tunnels,
pick the tunnel, Public hostname (the menu names move around), add:

| Field | Value |
|---|---|
| Subdomain / Domain | `secopspipeline` / `bibektripathy.com` |
| Path | *(empty)* |
| Type | `HTTP` |
| URL | `gateway-demo:8080` |

The dashboard also creates the DNS record. In the same dashboard, turn on
Always Use HTTPS, and check that Bot Fight Mode and Browser Integrity Check do
not challenge git's user agent (test with a real `git push`, not only a
browser). Check it from outside:
`https://secopspipeline.bibektripathy.com/` loads the landing page and
`https://secopspipeline.bibektripathy.com/metrics` is a 404.

**Cloudflare's Email Address Obfuscation.** The landing page's commands contain
`user.email=visitor@example.invalid`. With Email Address Obfuscation on,
Cloudflare rewrites that into a `[email protected]` link, and its decoder
script cannot restore it under the landing page's Trusted Types CSP, so a
copied command fails. Every demo page therefore sends `Cache-Control:
no-store, no-transform`: Cloudflare documents that it does not obfuscate a
response that carries `no-transform`. If the commands still show `[email
protected]`, check the header with `curl -sI` on `/`, or turn Email
Obfuscation off for the hostname with a Configuration Rule.

---

## Outer rate limit: Cloudflare WAF

The gateway limits each visitor itself (`demo.caps`, the push limiter, the
decision limiter). Those limits run on the laptop, so put a cheaper layer in
front of them, in Cloudflare: Security, WAF, Rate limiting rules, create a
rule.

| Field | Suggested value |
|---|---|
| Expression | `(http.host eq "secopspipeline.bibektripathy.com" and not http.request.uri.path eq "/demo/events")` |
| Characteristics | IP |
| Requests / period | 20 requests per 10 seconds |
| Action | Block |
| Duration | 10 seconds |

A git push is several requests (an `info/refs` GET and a `git-receive-pack`
POST, plus a probe), and the landing page loads its CSS, so leave room. If
your plan allows a second rule, a stricter one for pushes can use
`(http.host eq "secopspipeline.bibektripathy.com" and http.request.method eq "POST")`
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
- The live feed shows only the four event fields described in [Live feed](#what-an-event-contains).
  Its in-memory ring of recent events holds those same keys, is cleared at every
  reset, and is rebuilt from the audit log at startup. It never carries a visitor hash.
- The audit page ([Tamper with the audit log](#tamper-with-the-audit-log))
  shows, per entry, only its number, the short `prev_hash` and `hash`, the
  verdict and the time. It never carries a push id, repo, ref, visitor hash,
  reasons, revisions or counts, and the repo value a visitor types into the
  tamper form is never echoed back. A visitor's edit lives in memory for the
  length of one request and is not stored or logged: the log line for a tamper
  records the field, the mode, the entry number and the outcome, with the
  salted visitor hash as for other requests.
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
| `demo.caps.feed_max_streams`, `feed_streams_per_ip` | `100`, `3` | Open live-feed streams, in total and per visitor ([Live feed](#limits)) |
| `demo.caps.tamper_per_ip_per_minute` | `10` | Tamper posts per visitor per minute ([Limits](#limits-1)) |
| `demo.caps.tamper_max_log_bytes` | 2 MiB | The audit log copied into memory per tamper request, at most two copies each and four requests at once, so at most 16 MiB at the default, of the 512 MiB |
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
| Too many live-feed streams | `503`, with `Retry-After: 30`: "live feed is full, try again shortly" |
| Too many tamper posts from one visitor | `429`, with `Retry-After`, on the page |
| Four tamper runs already going | `503`, with `Retry-After: 5`: "Other visitors are using this page right now. Try again in a few seconds." |
| Audit log over `tamper_max_log_bytes` | "The audit log is larger than this page copies ..." (`200` on `GET /demo/audit`, `503` on the post) |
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
  new chain. The audit page ignores them: it counts only anchors published
  since the reset, so after a reset it says "No anchor has been published since
  the last demo reset." until the next publish. With `audit -verify -anchors`,
  use only anchors published since the last reset, or verify without
  `-anchors`. An old anchor file reports
  "log truncated or rewritten" for the old chain, which is expected, not
  tampering.
- **The audit page's anchor check is a demonstration.** It reads anchors from
  the gateway process's own record of what it published, and a rewrite of
  entries newer than the latest anchor is not caught until the next anchor
  ([The anchor story](#the-anchor-story)). The check that does not trust the
  gateway is `audit -verify -anchors` against the shipped log.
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

Upgrade: bump the image tag (or digest) in the stack's `compose.yaml` and
redeploy (in Dockge: edit the stack, then Update/Deploy). If you build from a
checkout instead, pull the repository and run `docker compose up -d --build`
in the stack. The volume survives, and the demo state is
disposable anyway, so there is no migration step beyond what the gateway does
itself ([Upgrading](operations.md#upgrading)).

Stopping (`down`, `stop`, or a recreate on redeploy) sends SIGTERM. The
gateway logs `shutting down; waiting for in-flight pushes` and gives pushes
already being scanned up to `server.shutdown_timeout` (30s) to finish; the
compose file sets `stop_grace_period: 45s` so Docker does not kill it first.

Tear down: `docker compose -f deploy/demo/compose.yaml down` stops it and keeps
the volume. `docker compose -f deploy/demo/compose.yaml down -v` also deletes
`gateway-demo-data`, which is the demo's volume only (the external network and
any other stack's volumes are untouched). Remove the cloudflared ingress rule
and the WAF rule as well.

See also: [Running behind a reverse proxy](operations.md#running-behind-a-reverse-proxy),
[Audit log](operations.md#audit-log), [Configuration](configuration.md).
