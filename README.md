# SecOpsPipeline

**A commit quarantine gateway: a git proxy that holds every push in
quarantine, scans it, and forwards it upstream only if policy allows.**

![A terminal pushes a clean commit through the gateway, which releases it upstream. Then AWS's documented example secret key is blocked, with the masked finding and the policy's reasons shown; the amended commit is released, and AWS's example access key ID is held for a reviewer. The secrets are AWS's published example keys, shown masked.](docs/media/push.gif)

*Recorded by `make demo-gif` against a throwaway local gateway; see [Development](docs/development.md#demo-gifs).*

A pre-commit hook is advice. `git push --no-verify` skips it, and so does a
push from CI, a web editor, or any machine where the hook was never
installed. This sits **in the push path** instead, where there is nothing to
skip.

[![ci](https://github.com/BibekTripathy/SecOpsPipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/BibekTripathy/SecOpsPipeline/actions/workflows/ci.yml)
[![release](https://github.com/BibekTripathy/SecOpsPipeline/actions/workflows/release.yml/badge.svg)](https://github.com/BibekTripathy/SecOpsPipeline/actions/workflows/release.yml)

**Live demo:** <https://secopspipeline.bibektripathy.com>. Anyone can push an
example secret to it without a token and watch the gateway reject it; see
[the demo guide](docs/demo.md).

### Try it

The [landing page](https://secopspipeline.bibektripathy.com) has three
pushes with three outcomes: a clean commit is released, AWS's example access
key id is held for a reviewer (at `/demo/holds`), and AWS's example secret
access key is blocked. This is the blocked one:

```sh
git init demo-secret-key && cd demo-secret-key
printf '%s\n' 'aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' > credentials.txt
git add credentials.txt
git -c user.name=visitor -c user.email=visitor@example.invalid commit -m 'try the demo'
git push https://secopspipeline.bibektripathy.com/demo/playground.git HEAD:refs/heads/try/readme-$RANDOM
```

Only `refs/heads/try/*` is accepted, so any new `try/` name works; `$RANDOM`
keeps two visitors from colliding. Both keys are AWS's published examples and
grant nothing. The demo is wiped every 6 hours. The output is the one under
[What a blocked push looks like](#what-a-blocked-push-looks-like).

![The demo's audit log page: a verified hash chain with one anchored entry, the demo reset.](docs/images/demo-audit-log.png)

---

## What it does

A developer pushes to the gateway instead of to GitHub. The gateway:

1. **Quarantines** the push — objects land in a throwaway bare repo, nothing
   reaches the real remote yet.
2. **Scans** only the new commits and changed files, every plugin in parallel.
3. **Decides** with a YAML policy: `release`, `block`, or `hold`.
4. **Acts** — forwards with its own deploy key, rejects with the findings in
   the developer's terminal, or parks it for a reviewer.
5. **Records** a tamper-evident audit entry and a SARIF report, every time.

The property that makes it work: **developers have write access to the
gateway, and only the gateway has write access to the real remote.** There is
no second route, so there is nothing to bypass.

### Why "catch it in CI" is too late

Once a credential is pushed it is on the remote's disk, in its backups,
possibly in a webhook payload and a CI log, and visible to anyone watching the
repository. Force-pushing it away undoes none of that — the credential has to
be rotated. The only cheap outcome is that it never arrives.

---

## Where it sits

```
BEFORE                              AFTER

 developer                           developer
     │                                   │
     │ git push                          │ git push
     ▼                                   ▼
  GitHub                          ┌──────────────┐
                                  │   gateway    │  scan ▸ policy ▸ verdict
                                  └──────┬───────┘
                                         │ only if released
                                         ▼
                                      GitHub
                                 (gateway's deploy key
                                  is the only write access)
```

| | Pre-commit hook | **This gateway** | CI scan |
|---|---|---|---|
| Bypassable with `--no-verify` | yes | **no** | n/a |
| Runs before the remote sees it | yes | **yes** | no |
| Covers pushes from CI and web editors | no | **yes** | yes |
| Needs developer setup | yes | **no** | no |
| Secret already leaked when it fires | no | **no** | **yes** |

It is **not** a replacement for CI scanning and not a SAST platform. It is one
narrow thing: the last point at which a secret can still be stopped cheaply.

### Compared with GitHub push protection

GitHub's own [push protection](https://docs.github.com/en/code-security/secret-scanning/introduction/about-push-protection)
also stops secrets before they land, and for a team that only uses GitHub it
needs no extra server. The differences:

| | GitHub push protection | **This gateway** |
|---|---|---|
| What it scans | Secrets only | Secrets, plus dependency, IaC and commit-signature scanners |
| Where it works | Documented for GitHub-hosted repositories | Any git remote it can push to over SSH with its deploy key |
| Developer bypass | By default anyone with write access can bypass with a stated reason; each bypass raises an alert and an audit event | None: there is no second route to the remote |
| Reviewer flow | [Delegated bypass](https://docs.github.com/en/code-security/secret-scanning/using-advanced-secret-scanning-and-push-protection-features/delegated-bypass-for-push-protection/about-delegated-bypass-for-push-protection): people outside the bypass list file a request that a reviewer approves or denies | `hold` verdict, approved or rejected from the dashboard |
| Cost | Free on public repositories; private repositories need [GitHub Secret Protection](https://docs.github.com/en/get-started/learning-about-github/about-github-advanced-security) (paid) | Free software (GPLv3); you run it |
| Self-hosted | On [GitHub Enterprise Server](https://docs.github.com/en/enterprise-server@latest/code-security/secret-scanning/introduction/about-push-protection) | Self-hosted only |

What push protection has that this does not: no setup for GitHub-hosted
repositories, and secret patterns GitHub maintains with its partners. This
gateway is a server you deploy and keep running.

---

## Quick start

Requires Go 1.27+ and `git` on `PATH`.

```sh
git clone https://github.com/BibekTripathy/SecOpsPipeline.git
cd SecOpsPipeline
make build

# edit configs/gateway.example.yaml so repos."acme/api".url is your remote
./bin/gateway user  -create alice
./bin/gateway token -user alice -issue laptop -scopes push
./bin/gateway serve -config configs/gateway.example.yaml
```

Then point a repository at it:

```sh
git remote add gateway http://token:sqg_YOURTOKEN@localhost:8080/acme/api.git
git push gateway main
```

The token is printed **once** — only its SHA-256 digest is stored.

**Reviewer dashboard.** It is enabled by default: `gateway serve` serves a
browser dashboard for held pushes on the admin listener, but only when that
listener is loopback. With the example config that is
<http://127.0.0.1:9090/dashboard/>. Log in with a token that has the `review`
scope (it cannot push):

```sh
./bin/gateway user  -create bob
./bin/gateway token -user bob -issue dashboard -scopes review -repos acme/api
```

From the dashboard a reviewer can approve, reject or expire a held push (each
with a required note). The overview counts come from the audit log, so they
survive restarts, and failed logins are rate limited per client address.

![A reviewer signs in to the dashboard with a review token, opens the held push from the terminal demo, and sees the masked AWS example access key ID. They approve it with a required note, and the overview counts update.](docs/media/dashboard.gif)

→ [Reviewer dashboard](docs/usage.md#reviewer-dashboard)

**Behind a reverse proxy.** Set `server.trusted_proxies` so rate limits and
logs see the real client address instead of the proxy's, and
`dashboard.origin` to the public URL. A cloudflared example, and which paths
to publish, are in
[Running behind a reverse proxy](docs/operations.md#running-behind-a-reverse-proxy).

Credential verification is off by default; turn it on per provider under
`scan.verify` ([configuration](docs/configuration.md#scanning)). Enabling a
provider sends the credentials it matches to that provider.

With Docker:

```sh
docker compose up -d
```

→ [Using the gateway](docs/usage.md) · [Operations](docs/operations.md)

---

## What a blocked push looks like

```
remote:
remote:   commit quarantine gateway
remote:   --------------------------------------------------------
remote:   repo     acme/api
remote:   push     91156c1135137d4a
remote:   verdict  BLOCKED -> nothing was pushed
remote:
remote:   2 finding(s):
remote:
remote:     high     aws-secret-access-key        config.go:12
remote:              AWS secret access key committed [wJal********************************EKEY]
remote:     high     generic-assigned-secret      config.go:12
remote:              Credential-looking value assigned to a secret-named variable committed [wJal********************************EKEY]
remote:
remote:   why:
remote:     - rule "any-verified-secret" -> block (2 finding(s))
remote:     - rule "unverified-secret-needs-review" -> hold (2 finding(s))
remote:
remote:   Your commits were never forwarded. Remove the findings above and push
remote:   again. If a credential was real, rotate it: it exists in your local
remote:   history even though it did not reach the remote.
remote:
 ! [remote rejected] main -> main (pre-receive hook declined)
```

This is real output from the example policy, for AWS's documented example
secret access key. The strictest matching rule wins, so `block` beats `hold`.
(The example access key id alone is only `medium` and is **held**, not
blocked.)

The secret is redacted — a tool that reports a leak must not be a second leak.

With a provider enabled under `scan.verify`, a credential the provider
confirms is live is raised to critical and marked `(verified live)`, and a
policy can block it. One the provider rejects keeps its severity and is marked
`(provider rejected it)`. See [verification](docs/scanners.md#3-verification).

---

## Documentation

| Guide | For |
|---|---|
| **[Using the gateway](docs/usage.md)** | pushing, fixing a rejection, `gateway scan`, reviewing held pushes (CLI and dashboard), full CLI |
| **[Configuration](docs/configuration.md)** | every setting, the data directory, startup validation |
| **[Policy and baselines](docs/policy.md)** | turning findings into verdicts, accepting known findings |
| **[Scanners](docs/scanners.md)** | what each one detects, and how to add one |
| **[Operations](docs/operations.md)** | deploying, Docker, metrics, audit log, backups, troubleshooting |
| **[Architecture](docs/ARCHITECTURE.md)** | push lifecycle, why git enforces the verdict, threat model |
| **[Public demo](docs/demo.md)** | demo mode: a token-free "try to leak a secret" instance, its safety rails, deployment and resets |
| **[Development](docs/development.md)** | building, the test suites, how this repo gates itself |
| **[Roadmap](docs/ROADMAP.md)** | what is done, what is not, and the honest gaps |

Measured: [detection report](docs/detection-report.md) ·
[benchmark](docs/benchmark.md)

---

## Measured results

**Detection**, from the generated
[detection report](docs/detection-report.md) (`make redteam`):

| Set | Planted | Detected |
|---|---:|---:|
| Main corpus (written against existing rules; gates CI at 95%) | 80 | **80 (100%)** |
| Frontier (shapes found missing; reported, not enforced) | 5 | 0 |
| **Both sets** | **85** | **80 (94.1%)** |

Look-alike files: 43 (UUIDs, git SHAs, checksums, public keys,
`.env.example` templates, `os.Getenv` calls, CI secret interpolation). False
positives: **0**.

Before the nine rules added for Azure Storage keys, npm, PyPI, Vault, Twilio,
SendGrid, and Slack and Discord webhooks, the scanner caught 67 of the same
85 (78.8%). The five it still misses: a pre-1.10 Vault `s.` token, a
hex-encoded AWS secret key, a hex-encoded AWS access key id, base64 of a bare
AWS secret key, and an unquoted password in a `.env` file.

*What that does not mean:* every case in the main corpus was written against
a rule that already exists, so its 100% shows **no regression**, not that
nothing escapes. The honest number is the one across both sets: 80 of 85. The
corpus still earns its keep — it found two real gaps in the generic-assignment
rule — and the **false positive count is the number that decides** whether
developers trust the tool or route around it.

**Cost** — the scan time the gateway adds to a push (network transfer and
git's own packfile handling are excluded):

| 1 file, 4 KB | 50 files, 8 KB | 200 files, 8 KB | 500 files, 16 KB |
|---:|---:|---:|---:|
| 7.6 ms | 17.1 ms | 46.6 ms | 160 ms |

Measured on an Intel Xeon @ 2.10 GHz (4 cores), median of 6 runs, with the
nine rules added since v0.3.1; see [the benchmark](docs/benchmark.md) for
the full table, what the nine rules cost (about 9% on the 500-file push,
nothing measurable on smaller ones), earlier before/after comparisons and
setup, and reproduce with `make bench`.

Writing these benchmarks found two problems that made the 200- and 500-file
pushes 21× and 18× slower than they are now: a `git` process spawn per changed
file, and ten regexes run against every line.

---

## Status

The current release is **v0.3.1**. v0.2.0 added the reviewer web dashboard and
credential verification for GitHub, Slack and AWS (off by default). v0.3.0
added:

- dashboard improvements: the overview is counted from the audit log, and a
  held push can be expired from the dashboard or the CLI;
- the real client address behind a trusted reverse proxy, with rate limits on
  dashboard logins and back-off for git clients that keep presenting failing
  credentials;
- demo mode: a public instance where anyone can push an example secret without
  a token, with a live feed of what the gateway just did and an audit-chain
  page where a visitor can tamper with an in-memory copy of the log;
- an Aho-Corasick prefilter, so the secrets scanner checks each line against
  one automaton before it runs any regex.

v0.3.1 fixes the public demo behind Cloudflare: its pages now send
`Cache-Control: no-transform`, so Cloudflare's email obfuscation no longer
breaks the landing page's copy-paste commands. It also makes two test
packages ignore the developer's own git config.

The MVP is complete and tested: 924 test functions across 31 packages,
including an end-to-end suite that drives a real `git push`.

<!-- counted with: grep -rhE '^func Test[A-Z_][A-Za-z0-9_]*\(t \*testing\.T\)' --include=*_test.go . | wc -l  and  grep -rlE '^func Test[A-Z_][A-Za-z0-9_]*\(t \*testing\.T\)' --include=*_test.go . | xargs -n1 dirname | sort -u | wc -l  (top-level Test functions, TestMain excluded; packages containing at least one) -->

| Component | State |
|---|---|
| Smart-HTTP transport, quarantine, forwarding | working |
| Secrets scanner (patterns + entropy) | working |
| Dependency scanner (OSV, Go/npm/PyPI, CVSS v3) | working |
| IaC scanner (Docker, Actions, Terraform, K8s) | working |
| Commit signature scanner | working |
| Policy engine, per-repo overrides, baselines | working |
| Hold-for-approval + review CLI (`-note` required) | working |
| Reviewer web dashboard (admin listener, session login, approve/reject/expire, audit-log overview) | working |
| Login and git-credential rate limiting; real client address behind a reverse proxy | working |
| `review` token scope (dashboard only; cannot push) | working |
| Review notes: required, 2000 characters max, refused if they contain a credential | working |
| Ref, author, committer and tag scanning; masked wherever shown | working |
| Audit log read from a locked snapshot (no false failures mid-append) | working |
| Hash-chained audit log, SARIF reports | working |
| PAT auth, scopes, revocation | working |
| Prometheus metrics, health endpoints | working |
| Container image, CI/CD | working |
| Credential verification | working (GitHub, Slack, AWS; off by default) |
| Public demo mode (anonymous pushes to `try/*`, scheduled reset) | working; live at [secopspipeline.bibektripathy.com](https://secopspipeline.bibektripathy.com) |
| SAST, Sigstore/gitsign | not started |

Known gaps are listed plainly in [the roadmap](docs/ROADMAP.md#honest-gaps).
The ones that would matter in production: credential verification covers
GitHub, Slack and AWS only and is off by default, so for any other credential
type a live key and a rotated one look the same to the policy engine; and the
dashboard's login sessions live in memory, so a gateway restart ends them.

### One deployment requirement

> **Developers must not have write access to the upstream remote. Only the
> gateway may.** If both can write, there are two paths to the remote and the
> gateway is a suggestion. The gateway cannot detect this misconfiguration.

---

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE).
