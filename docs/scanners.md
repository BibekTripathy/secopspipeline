# Scanners

Each scanner is a plugin behind a one-method interface, run in parallel over
every push. A scanner returns **findings, never verdicts** — what a finding
means is [the policy's job](policy.md), which is what lets the same plugin
block in one repository and merely warn in another.

| Scanner | Detects | Status |
|---|---|---|
| [secrets](#secrets) | committed credentials | working |
| [deps](#dependencies) | known vulnerabilities via OSV | working, opt-in |
| [iac](#infrastructure-as-code) | risky infrastructure definitions | working |
| [signature](#commit-signatures) | unsigned or untrusted commits | working |
| sast | — | not started |

---

## What each scanner sees

A push is described two ways, and each scanner uses the one that fits:

- **Every new blob** (`Target.NewBlobs`): each distinct blob the push
  introduces, found with `git rev-list --objects ... --not --all`. This
  includes blobs added in one commit and removed in a later commit of the
  same push, and blobs in intermediate commits or merged branches. The
  **secrets** scanner reads this, because a credential that was ever pushed
  is leaked even if the tip no longer contains it.
- **Net diff** (`Target.Files`): for an update, `old..new`; for a new ref,
  the diff against the commits the branch grows from (the merge-base with
  existing refs), or against the empty tree when no history exists yet.
  The **iac** and **deps** scanners read this, because they judge the
  resulting state, not the history.

## Secrets

Three layers, in increasing cost and decreasing false-positive rate.

### 1. Patterns

Nineteen rule families, each anchored on a provider-specific prefix or name:

| Rule | Catches |
|---|---|
| `aws-access-key-id` | `AKIA` / `ASIA` / `ABIA` / `ACCA` keys |
| `aws-secret-access-key` | the 40-char secret half, by variable name |
| `github-token` | `ghp_` `gho_` `ghu_` `ghs_` `ghr_` |
| `slack-token` | `xoxb-` `xoxa-` `xoxp-` `xoxr-` `xoxs-` |
| `stripe-secret-key` | `sk_live_` `sk_test_` `rk_live_` `rk_test_` |
| `google-api-key` | `AIza…` |
| `gateway-token` | this gateway's own `sqg_` tokens |
| `private-key` | PEM private key headers |
| `jwt` | three-segment signed tokens |
| `azure-storage-key` | `AccountKey=` followed by an 88-character base64 key, as in a connection string |
| `npm-token` | `npm_…` access tokens |
| `pypi-token` | `pypi-AgE…` upload tokens for pypi.org and test.pypi.org |
| `vault-token` | `hvs.` `hvb.` `hvr.` HashiCorp Vault tokens |
| `twilio-api-key` | `SK` + 32 hex, the API key SID |
| `twilio-auth-token` | `TWILIO_AUTH_TOKEN` + 32 hex, by variable name |
| `sendgrid-api-key` | `SG.<id>.<secret>` |
| `slack-webhook` | `hooks.slack.com/services/T…/B…/…` incoming webhook URLs |
| `discord-webhook` | `discord.com/api/webhooks/<id>/<token>` URLs |
| `generic-assigned-secret` | a long value assigned to a secret-named variable |

**Severity.** The original ten rules report `medium`, raised to `high` when
the entropy layer also fires on the value. The nine newer rules fix their
severity instead, because a prefix- or name-anchored token is a credential
whatever its entropy (a random npm token falls under the entropy threshold
about 1.4% of the time, measured over 100,000 generated values, and would then
only be held):

- `high`: `azure-storage-key`, `npm-token`, `pypi-token`, `vault-token`,
  `twilio-api-key` (the SID is an identifier, but its secret half has no
  recognisable shape, so the SID is the one detectable sign of a leaked key
  pair), `twilio-auth-token` and `sendgrid-api-key`.
- `medium`: `slack-webhook` and `discord-webhook`, because a webhook can post
  into one channel and cannot read anything.

Under the example policy (`configs/policy.example.yaml`) `high` blocks and
`medium` holds. `github-token` and `stripe-secret-key` keep the entropy rule,
so about 1.4% and 3.7% of real tokens of those shapes come out `medium` and
are held rather than blocked under the example policy (see the roadmap's
honest gaps).

`azure-storage-key` also reports the Azurite emulator's published account
key, as `aws-access-key-id` reports AWS's documented example keys. Accept it
with a baseline entry scoped to the file that carries it, as this repo does
for AWS's examples; `configs/baseline.example.yaml` shows one.

Rules are anchored on prefixes rather than "looks long and random" on
purpose: **a rule that fires on anything high-entropy trains people to ignore
the scanner**, and a scanner people ignore is worse than none.

`generic-assigned-secret` is the exception, and it carries a 12-character
floor so `"changeme"` and `"none"` are placeholders rather than findings. Two
shapes it handles that are easy to get wrong, both found by the corpus:

```json
{ "api_key": "…" }      // a quoted JSON key, with a closing quote before the colon
```
```python
SECRET_KEY = "…"        # a keyword with a suffix, not directly followed by =
```

It skips three kinds of value that have its shape but are not credentials:
anything starting with `urn:` (a token-type identifier, not a token); a URL
with no userinfo, query string or fragment (a token endpoint, not a token); and
a single repeated character after an optional prefix of up to four characters
(`"SK"` followed by 32 `x`'s, a documentation placeholder). A URL that carries
credentials (`postgres://user:pass@…`, `https://user:token@…`) or a signed query
(`?sv=…&sig=…`) is still reported, and so is a credential later on the same
line as a skipped value.

### 2. Entropy

Shannon entropy per character, for credentials with no fixed shape.
Thresholds are per-charset because base64 reaches ~6 bits/char while hex tops
out at 4 — one threshold for both would either miss hex secrets or flag every
checksum.

### 3. Verification

Where a provider offers a cheap read-only check, the scanner can ask whether
the credential is actually live. **This is what separates a rotated example
key from a working production key**, and it is why a policy can block verified
secrets while only holding unverified guesses.

Three providers are built in. Each one is **off by default** and is enabled
on its own under `scan.verify` (see [configuration](configuration.md#scanning)):

| Provider | Rule | Check | Verified | Unverified |
|---|---|---|---|---|
| `github` | `github-token` | `GET {api_url}/user` with the token | HTTP 200 | HTTP 401 |
| `slack` | `slack-token` | `POST {api_url}/auth.test` with the token | `ok: true` | `invalid_auth`, `not_authed`, `token_revoked`, `token_expired`, `account_inactive` |
| `aws` | `aws-access-key-id` | a SigV4-signed `sts:GetCallerIdentity` | HTTP 200 | `InvalidClientTokenId`, `SignatureDoesNotMatch` |

Any other answer is inconclusive, including a rate limit, a server error or a
timeout. GitHub refuses installation tokens (`ghs_`) on `/user`, so those
are always inconclusive.

The AWS check needs the secret key as well as the key ID. Each
`aws-access-key-id` is paired with the **nearest** `aws-secret-access-key`
match in the same file, message or metadata value. It gets exactly one call,
and no other combinations are tried. The secret key is used only to sign that
request and is never sent. A key ID with no secret key in its blob is
`unknown` with reason `missing_pair`. The secret key finding receives the
same status as its key ID.

**Enabling a provider sends the credentials it matches to that provider.**
Turn one on only where that is acceptable.

Every secrets finding has a status:

| Status | Meaning | Severity |
|---|---|---|
| `verified` | the provider accepted the credential | raised to `critical` |
| `unverified` | the provider definitively rejected it (revoked, expired, invalid) | unchanged |
| `unknown` | not checked, or the check was inconclusive | unchanged |

The base severity is exactly what it is with verification off: `medium`, or
`high` if the entropy layer also fires, or the rule's fixed severity. Verification never lowers a
severity, so a rejected key keeps its base severity.

Each finding's metadata key `verification_reason` says why it has its status:

| Reason | Meaning |
|---|---|
| `disabled` | no provider is enabled, so nothing was checked |
| `no_provider` | no enabled provider handles this rule |
| `provider` | the provider gave a definitive answer |
| `cached` | the answer came from the in-memory cache |
| `error` | the check failed (transport error or unexpected response) |
| `timeout` | the per-call timeout expired |
| `rate_limited` | the shared rate limiter had no token free |
| `push_cap` | the push reached `max_calls_per_push` |
| `push_deadline` | the push used up its `push_budget` |
| `missing_pair` | an AWS key ID had no secret key in its blob |

The policy engine evaluates every push twice: once with the real statuses,
and once with every status treated as `unknown`. It applies the stricter of
the two verdicts, so verification can never turn a block into a hold or a
hold into a release. See [policy](policy.md#how-rules-are-evaluated).

The result is shown in the terminal push output and in `gateway review` as
" (verified live)", " (provider rejected it)" or " (verification
inconclusive)". The last is left out when the reason is `disabled` or
`no_provider`, because nothing was checked. The status is also in the SARIF
result properties `verification` and `verification_reason`, and in the
dashboard's hold-detail Verification column.

**Never verified:** `gateway scan`, which runs locally and in CI, and the
review-note credential check. Neither sends anything to a third party.

Verification is bounded. Calls share one rate limiter, each has a timeout,
and each push has a call cap and a time budget. Answers are cached in memory
only, keyed by a SHA-256 hash of the rule, the secret and its paired secret key. Only
`verified` and `unverified` answers are cached, never `unknown`. The raw
secret is never logged, cached or put in an error. The HTTP client follows no
redirects, and endpoints must use `https` (plain `http` is accepted only on
loopback, for tests). The settings are in [configuration](configuration.md#scanning),
and the `verification` rule field is in [policy](policy.md#policy).

### Redaction

Every reported value is masked (`AKIA************MPLE`) in the terminal, the
SARIF report and the audit log. **A tool that reports a leak must not be a
second leak.** A corpus test sweeps every case to confirm no raw value
escapes.

### Skipped content is reported, never silent

A scanner that quietly skips things gives an attacker somewhere to hide: name
a text file `x.png`, put a NUL byte first, or pad it past a size limit. So
nothing is skipped without a finding. The [IaC](#size-limit-and-skip-notices-1)
and [dependency](#size-limit-and-skip-notices) scanners follow the same rule
with `iac.skipped` and `deps.skipped`; this section covers the secrets scanner.

| Content | What happens | `secrets.skipped` reason |
|---|---|---|
| NUL byte in the first 8000 bytes (git's own "binary" test) | not pattern-scanned | `binary` |
| the same, in a file whose name is on the skip list (`*.png`, `*.pdf`, …) | not pattern-scanned | `skipped-extension` |
| larger than `max_file_bytes` (1 MiB) | the **first** `max_file_bytes` are scanned; the rest is not | `too-large` |
| text in a file whose name is on the skip list (`*.lock`, `go.sum`, `x.png`) | **scanned like any other file** | none |

A name on the skip list therefore only explains why a binary file was not
scanned; **it never exempts text**. The default list is `*.min.js`, `*.lock`,
`go.sum`, `*.pdf`, `*.png`, `*.jpg`.

Each skip is a `secrets.skipped` finding at `low` severity carrying the path
and `reason` and `size` metadata, and increments
`gateway_scan_skipped_total{scanner="secrets",reason="…"}`. By default it changes nothing about
the verdict, so a push that merely contains an image still releases. Set
[`secrets.on_skip`](policy.md#secrets-settings) to `hold` or `block` to make a
skip decide the push.

What this does **not** do, and what to expect:

- **Binary content is not searched.** A secret in a NUL-prefixed text file is
  not detected; the guarantee is that the file is reported, and with
  `on_skip: hold` or `block` that stops the push. Scanning decoded printable
  runs of binaries is possible but trades a lot of noise for it.
- **Past the size limit is not searched.** A credential after the first
  `max_file_bytes` of a large file is not detected; the file is reported as
  `too-large`. Raise `max_file_bytes` for repositories that need it. The
  scanner holds that much of each file in memory, so policy caps it at 64 MiB.
- A single line may be as long as the file; the scan does not stop at an
  over-long line.

### Commit messages

Each new commit's message is scanned with the same rules. A credential pasted
into a message is in the push but in no file. Findings are attributed to the
commit: `commit` holds the sha and `file` is `commit:<sha>`, so baselines and
`path_glob` rules can address them. Author and committer identities, annotated
tags and ref names are scanned too; see the next section.

### Ref names, identities and tags

Free text the pusher controls travels with the push and is recorded wherever
the push is, so the secrets scanner treats it as scanned content, with the same
rules. A match is a normal finding (masked excerpt, same severity), so policy
holds or blocks the push and it does not reach upstream unless a reviewer
approves it. What is scanned, and how a finding is attributed in `file`:

| Content | `file` | Notes |
|---|---|---|
| ref name | `ref:<masked ref>` | not scanned for a deletion (see below) |
| each new commit's author identity | `author:<sha>` | `commit` holds the sha |
| each new commit's committer identity | `committer:<sha>` | |
| an annotated tag's tagger | `tagger:<sha>` | `<sha>` is the tag object |
| an annotated tag's message | `tag:<sha>` | |

The ref in `ref:<masked ref>` is already masked, so the finding never carries
the raw value, and baselines and `path_glob` rules address that masked form.

A **deletion** (new revision all zeros) does not have its ref name scanned: it
sends nothing new upstream, and blocking it would stop people cleaning up a
leaked branch. (In practice the gateway currently rejects a deletion push
before scanning, and the rejection does not leak the ref; see the
[roadmap](ROADMAP.md#honest-gaps).) The name is still masked wherever it is
recorded or shown.

#### Masking

`secrets.Mask` replaces every match of the default rules in a string with its
redaction, keeping the surrounding text readable (a base64 run that decodes to
a credential is masked whole). It is idempotent. These sites apply it, through
`gateway.DisplayRef`, `DisplayAuthor` and `DisplayError`:

- audit entry refs, whether written for a push, an outbox delivery or a
  review decision;
- log fields and stored forward errors;
- the `gateway review` output;
- the dashboard's holds list, hold detail, audit page and commit authors;
- the signature scanner's metadata.

**The raw ref is kept only in the store and in the quarantine repository.**
Forwarding an approved push needs the real name, so the push goes upstream
under it; nothing that is logged, audited or shown carries it.

#### Limits

- `generic-assigned-secret` needs the value **quoted**
  (`password = "..."`). An unquoted `password: hunter2hunter2` is not detected,
  in a note, a message or a file.
- A long masked value can still match `generic-assigned-secret`: the rule
  accepts any run of 12 or more non-quote, non-space characters, and a mask
  (first and last four characters around `*`) is such a run. Masking a value
  does not guarantee that rescanning it in a quoted assignment finds nothing.
- Rules bounded by `\b` miss a secret glued to word characters: a branch named
  `release_AKIA...` has no word boundary before the key, so the AWS rule does
  not fire.

### Encoded secrets

Runs of base64 (standard or URL-safe alphabet, padded or not) of at least 24
characters on one line are decoded, and if the result is at least 95%
printable text it is scanned with the same rules. Findings are reported at
the line of the encoded run with `encoding: base64` in their metadata and
" (base64-encoded)" in the message.

It is bounded by construction: each run is decoded at most once through a
reused buffer, so the work is linear in file size, runs over 64 KiB are left
alone, and **only one level** is unwrapped. A blob wrapped over several lines
(a 76-column PEM body) is not joined, and a double-encoded secret is not
found. Long identifiers and hashes that happen to be valid base64 decode to
non-text and are discarded.

### Prefilter: Aho-Corasick

Each rule declares lowercase literals, and a line can match the rule only if it
contains one of them (`akia`, `ghp_`, `private key`). All literals of all rules
go into one Aho-Corasick automaton. Each line is lowercased (ASCII only, into a
reused buffer) and scanned once. The rules whose literals were found are the
candidates, together with any rule that has no literals, which always runs.
Only the candidates' regexes run, in rule order, so the findings and their
order are exactly what they were before the prefilter.

Matching must report **every** literal present, including ones that overlap or
sit inside another. A leftmost or non-overlapping search stops at the first
literal it consumes, so a rule can be skipped silently. In `akiaws`, `akia`
(`aws-access-key-id`) and `aws` (`aws-secret-access-key`) share the `a` at
position 3; a non-overlapping search reports only one of them.

The library is [`github.com/coregx/ahocorasick`](https://github.com/coregx/ahocorasick)
v0.3.1: MIT, pure Go, no cgo, no dependencies. It was chosen over
`cloudflare/ahocorasick` (no tagged release; its plain `Match` mutates shared
state, so concurrent use needs its locked variant) and `BobuSumisu/aho-corasick`
(no release since 2020). This one is maintained, has a documented overlapping
search, is read-only after build so concurrent scans need no locks, and does not
allocate on a line with no literal. It does not need case folding, because the
line is lowercased first. It sits behind a small `literalSet` interface in
`internal/scanner/secrets/literalset.go`, the only file that names the library,
so it can be replaced without touching the scanner or the tests. If the
automaton cannot be built, every rule runs on every line.

A wrong literal is the worst failure a secret scanner has: a rule that silently
stops firing. The guards:

- The old per-rule check, `Rule.mayMatch` (`bytes.Contains` per literal), is
  kept in `prefilter_oracle_test.go` as the test oracle.
- `FuzzMatchesNaive` requires the automaton to select exactly the rules the
  oracle selects, for `DefaultRules` and for a synthetic rule set with
  overlapping and nested literals.
- `TestPrefiltersDoNotHideMatches` checks that a line a rule's pattern matches
  is a candidate of that rule. `TestEveryRuleHasAPrefilter` requires every
  default rule to declare literals, since a rule without them pays the full
  regex cost on every line.
- The [detection corpus](detection-report.md) confirms the end-to-end rate.

The cost is measured in the [benchmark](benchmark.md#prefilter-one-automaton-instead-of-a-literal-search-per-rule).
The prefilter alone takes 43-83% less time per line set, and secrets
`ScanContent` goes from 48 to 135 MiB/s. A 500-file push takes about half the
time. A 1-file push shows no measurable change, because `git` process spawns
dominate it. On code where many lines contain common words such as `token`,
`auth` or `secret`, more lines reach the regexes, which this does not touch, and
the gain shrinks.

---

## Dependencies

Known vulnerabilities from [OSV](https://osv.dev), which covers Go, npm, PyPI,
crates.io, Maven and more behind one schema.

| Manifest | Ecosystem | Notes |
|---|---|---|
| `go.mod` | Go | canonical `modfile` parser; replace directives applied |
| `requirements.txt` | PyPI | pinned `name==version` only |
| `package-lock.json` | npm | lockfile v1 and v3 |

**Only manifests the push changed are parsed**, so the cost tracks the size of
the change rather than the size of the project — a push that does not touch
dependencies makes no network call at all.

One batched query per push, then a detail fetch per distinct advisory, cached
on disk so a restarted gateway does not re-fetch. Entries expire after
`cache_ttl` (24h default) because advisories are revised.

### Severity

The advisory curator's rating wins where present — it reflects context a
vector does not carry. Otherwise the **CVSS v3 base score is computed from the
vector** and mapped to the specification's own bands. Records with neither
fall back to `medium`.

### Deliberate limits

- **Only pinned versions.** `flask>=2.0` names no single version, so there is
  nothing definite to ask a database about; reporting the lower bound would
  flag a version that may not be installed.
- **A manifest that fails to parse is reported, not an error.** A developer
  mid-edit must not trip `fail_closed` on an unrelated rule, so it is a
  `deps.skipped` notice (`unparseable`) rather than a scanner failure.
- **Local `replace` targets are dropped** — no database can look up `../lib`.
- **Only the manifests in the table are read.** Other lockfiles (`yarn.lock`,
  `go.sum`, `Cargo.lock`, …) are not dependency inputs yet; that is a
  coverage gap, not a skip, and produces no notice.

### Size limit and skip notices

A lockfile can legitimately be many megabytes, and a manifest is **parsed**,
not pattern-scanned, so the limit is generous: `dependencies.max_file_bytes`,
default **32 MiB**, at most 256 MiB.

**A manifest over the limit is not parsed at all — never parsed in part.** A
cut `package-lock.json` is invalid JSON, and a cut `go.mod` or
`requirements.txt` parses into a plausible but wrong dependency list, which
would be worse than none. Instead the file yields a `deps.skipped` finding
(`low`, with `reason`, `size` and `scanned: 0` metadata) and the database is
not asked about it:

| Manifest | `deps.skipped` reason |
|---|---|
| larger than `max_file_bytes` | `too-large` |
| rejected by its parser (including an over-long `requirements.txt` line) | `unparseable` |

Each notice counts toward `gateway_scan_skipped_total{scanner="deps",reason="…"}`
and, by default, changes nothing about the verdict. Set
[`dependencies.on_skip`](policy.md#iac-and-dependencies-settings) to `hold` or
`block` to make it decide the push. The parser's own error text is left out of
the notice, because it can quote file content. Notices are still reported when
the vulnerability database is unreachable.

---

## Infrastructure as code

19 rules, dispatched by file type.

| Kind | Matched by | Example rules |
|---|---|---|
| Dockerfile | `Dockerfile`, `*.dockerfile` | runs as root, `:latest`, `ADD` from a URL, `curl \| sh` |
| GitHub Actions | `.github/workflows/*.yml` | `pull_request_target`, script injection, unpinned third-party action, `permissions: write-all` |
| Terraform | `*.tf` | public ACL, `0.0.0.0/0` ingress, encryption disabled, literal password |
| Kubernetes | other `*.yml` / `*.yaml` | privileged, `hostNetwork`, `hostPath`, `runAsUser: 0`, privilege escalation |

Every finding carries a **remediation** — a finding a developer cannot act on
is just an obstacle. A test enforces that.

### Why pattern matching, not parsing

This runs in the push path, where a full HCL and YAML evaluator would be both
slow and a large attack surface for a scanner. So each rule reasons about one
line and fires only on an unambiguous literal. **Anything needing real
dataflow belongs in a dedicated IaC tool in CI**, not here.

Two consequences worth knowing:

- **Commented-out directives are ignored**, since they are not active
  configuration. This is the *opposite* of the secrets scanner, where a
  commented credential is still committed and still leaked.
- **The script-injection rule only applies inside a `run:` block.** The same
  `${{ github.event... }}` interpolation under `env:` is the *recommended
  fix*, so a rule that could not tell them apart would punish correct code.
  Block membership is tracked by indentation.

### Size limit and skip notices

`iac.max_file_bytes` (default **4 MiB**, at most 256 MiB) is the largest file
checked in full. Nothing is dropped silently: a file the scanner cannot fully
check yields an `iac.skipped` finding (`low`, with `reason`, `size` and
`scanned` metadata) and counts toward
`gateway_scan_skipped_total{scanner="iac",reason="…"}`.

| File | What happens | `iac.skipped` reason |
|---|---|---|
| larger than the limit, any kind but `.tf.json` | the **first** `max_file_bytes` are checked, **cut back to the last complete line**; the rest is not | `too-large` |
| larger than the limit, `.tf.json` | **not checked at all** | `too-large` |
| NUL byte in the first 8000 bytes (a UTF-16 file, say) | not checked: the rules are text patterns and would match nothing | `binary` |

The choice between "check the prefix" and "check nothing" follows from what
the rules are. Every IaC rule, for Dockerfiles, workflows, Terraform and
Kubernetes alike, is a pattern over a **single line**, and the one piece of
cross-line state (a workflow's `run:` block) is tracked by indentation going
forward. A prefix is therefore checked soundly: the lines in it mean what
they would in the whole file, and the notice says the rest was not looked at.
The cut is made at a line boundary because a half line can match what the
whole would not (`FROM node` out of `FROM node:18` reads as an untagged
image). A `.tf.json` file is JSON, whose structure is not line-shaped, so a
cut one is not read. Raise `iac.max_file_bytes` if you generate large
manifests and want them checked; only the first `max_file_bytes` of a file is
ever held in memory.

By default a notice changes nothing about the verdict. Set
[`iac.on_skip`](policy.md#iac-and-dependencies-settings) to `hold` or `block`
to make it decide the push.

Lines are read without a length limit. An earlier version stopped at the
first line over 1 MiB and ignored everything after it, silently.

### Dogfooding

This repository is scanned by its own rules (`make scan`). That caught a real
supply-chain issue in its own release workflow: a third-party action pinned to
a mutable tag. The fix was to remove the dependency entirely.

---

## Commit signatures

The one scanner that reasons about **who** pushed rather than **what** was
pushed.

| Rule | Severity | When |
|---|---|---|
| `commit-signature-invalid` | critical | signature present and bad |
| `commit-signature-untrusted` | high | signed by an unknown key |
| `commit-unsigned` | medium | no signature, and `require_signed_commits` is on |

Bad and untrusted signatures always report. Unsigned commits only report when
the repository requires signing, which suits a repo part way through adopting
it.

Verification relies on the git binary's own keyring, so keyless Sigstore /
gitsign signatures currently verify as "untrusted key". Proper Fulcio and
Rekor verification is [not implemented](ROADMAP.md#honest-gaps).

---

## Adding a scanner

```go
type Scanner interface {
    Name() string
    Scan(ctx context.Context, t *scanner.Target) ([]finding.Finding, error)
}
```

`Target` carries the repo, the ref, `old..new`, the new commits, the changed
files, and a shared batched blob reader. Use `t.ReadFile` (or
`t.ReadFilePrefix`, which returns the first N bytes plus the true size instead
of discarding an oversized file, or `t.ReadFileSized`, which returns the whole
file or just its size) rather than reaching for git directly, so your plugin shares the one `git cat-file --batch` process
the gateway opened for the push.

Never drop content without saying so: emit a `<scanner>.skipped` finding
(`finding.NewSkip`). Policy then treats it like the built-in ones: broad rules
ignore it, `on_skip` can act on it, and `gateway_scan_skipped_total` counts it.
Per-repository size limits arrive in `t.Limit("<scanner>", default)`.

Register it in `cmd/gateway/serve.go`. The pool stamps the scanner name
centrally, so a plugin cannot mislabel itself to dodge a policy rule.

Full detail, including the worker pool and determinism guarantees, in
[ARCHITECTURE.md](ARCHITECTURE.md#adding-a-scanner).

---

## See also

- [Policy and baselines](policy.md) — turning findings into verdicts
- [Detection report](detection-report.md) — measured rate and false positives
- [Benchmark](benchmark.md) — what scanning costs
