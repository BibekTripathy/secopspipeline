# Secrets scanner detection report

Corpus seed `20261026`. Regenerate with `make redteam`.

| Metric | Value |
|---|---|
| Planted secrets | 67 |
| Detected | 67 |
| **Detection rate** | **100.0%** |
| Look-alike files | 43 |
| False positives | 0 |

## By rule

| Rule | Detected | Planted |
|---|---|---|
| aws-access-key-id | 18 | 18 |
| aws-secret-access-key | 3 | 3 |
| gateway-token | 1 | 1 |
| generic-assigned-secret | 12 | 12 |
| github-token | 13 | 13 |
| google-api-key | 3 | 3 |
| jwt | 3 | 3 |
| private-key | 7 | 7 |
| slack-token | 3 | 3 |
| stripe-secret-key | 4 | 4 |

## What this number means

Every case in the corpus was written against a rule that already exists, so
a high rate means the scanner has not regressed -- not that nothing escapes
it. The corpus earns its keep in two other ways: it caught two real gaps in
the generic-assignment rule (a quoted JSON key, and a keyword with a suffix
such as `SECRET_KEY`), and it fails the build if a rule change
breaks detection or starts firing on look-alikes.

The false positive count is the number to watch. A scanner that cries wolf
gets bypassed, which is worse than no scanner at all.

## Frontier: shapes the scanner misses

The main corpus only holds shapes a rule already covers, so its rate cannot go
down by finding new gaps. The frontier is the opposite: credential shapes that
real projects use and the scanner does not catch. It is reported here, not
enforced: it does not count toward the detection floor and a miss does not
fail the build. A frontier case that is detected fails `TestFrontierStaysMissed`
and moves into the main corpus, so the two sets stay honest.

| Set | Detected | Total | Rate |
|---|---|---|---|
| Main corpus | 67 | 67 | 100.0% |
| Frontier | 0 | 18 | 0.0% |
| **Overall** | **67** | **85** | **78.8%** |

| Case | File | Should be caught by | Result | Rule fired |
|---|---|---|---|---|
| `azure-storage-conn-string-in-appsettings` | `appsettings.json` | `azure-storage-key` (no such rule yet) | missed | none |
| `azure-storage-conn-string-in-dotenv` | `.env` | `azure-storage-key` (no such rule yet) | missed | none |
| `npm-token-in-npmrc` | `.npmrc` | `npm-token` (no such rule yet) | missed | none |
| `npm-token-in-ci-env` | `.github/workflows/publish.yml` | `npm-token` (no such rule yet) | missed | none |
| `pypi-token-in-pypirc` | `.pypirc` | `pypi-token` (no such rule yet) | missed | none |
| `vault-token-in-dotenv` | `.env` | `vault-token` (no such rule yet) | missed | none |
| `vault-legacy-token-in-script` | `scripts/bootstrap.sh` | `vault-token` (no such rule yet) | missed | none |
| `twilio-api-key-in-dotenv` | `.env` | `twilio-api-key` (no such rule yet) | missed | none |
| `twilio-sid-and-auth-token-in-dotenv` | `.env` | `twilio-auth-token` (no such rule yet) | missed | none |
| `sendgrid-key-in-dotenv` | `.env` | `sendgrid-api-key` (no such rule yet) | missed | none |
| `sendgrid-key-in-js` | `mailer/index.js` | `sendgrid-api-key` (no such rule yet) | missed | none |
| `slack-webhook-in-workflow` | `.github/workflows/notify.yml` | `slack-webhook` (no such rule yet) | missed | none |
| `slack-webhook-in-python` | `alerts/notify.py` | `slack-webhook` (no such rule yet) | missed | none |
| `discord-webhook-in-js` | `bot/config.js` | `discord-webhook` (no such rule yet) | missed | none |
| `aws-secret-hex-in-script` | `deploy/bootstrap.sh` | `aws-secret-access-key` | missed | none |
| `aws-key-id-hex-in-script` | `deploy/bootstrap.sh` | `aws-access-key-id` | missed | none |
| `aws-secret-base64-in-yaml` | `config/app.yaml` | `aws-secret-access-key` | missed | none |
| `generic-password-unquoted-in-dotenv` | `.env` | `generic-assigned-secret` | missed | none |

### Main-corpus cases from the same exercise

These shapes were tried in the same exercise and the scanner already catches
them, so they live in the main corpus and count toward its rate.

| Case | File | Rule fired |
|---|---|---|
| `gcp-service-account-json` | `keys/deploy-sa.json` | `private-key` |
| `twilio-sid-and-auth-token-in-python` | `notify/sms.py` | `generic-assigned-secret` |
| `github-token-base64-in-dotenv` | `.env` | `github-token` |

## Detection through the push path

The rate above calls the scanner's `ScanContent` directly. To check that the
real push path does not lose anything on the way, `TestDetectionThroughPush`
(`test/redteam/push_test.go`) builds one temporary git repository holding the
whole corpus (positives and look-alikes) spread over 11 commits, then adds an
unrelated tip commit that deletes every corpus file. The net diff of the push
is therefore just one harmless file; the secrets only survive in history. The
test describes the push as `gateway.describe` does (`gitutil.NewCommits`,
`ChangedFiles`, `PushedBlobs`, with a shared `gitutil.BlobReader`) and runs
the secrets scanner's `Scan` over it. It does not stand up the full gateway
or quarantine repo.

| Path | Detected | Rate |
|---|---|---|
| `ScanContent` | 67/67 | 100.0% |
| Push path (history only, 111 blobs) | 67/67 | 100.0% |

Look-alikes producing extra findings via the push path: 0 of 43. The test
fails if the push-path rate drops below the `ScanContent` rate or if a
look-alike fires via push when it did not directly.

## Evasion cases

Five of the planted secrets, all `aws-access-key-id`, probe exemptions the
scanner used to have rather than a rule. They were invisible before:

| Case | Probes |
|---|---|
| `aws-key-in-dot-lock-file` (`x.lock`) | text under a skip-listed name |
| `aws-key-in-dot-png-file` (`x.png`) | text under a skip-listed name |
| `aws-key-in-go-sum` (`go.sum`) | text under a skip-listed exact name |
| `aws-key-base64-in-k8s-secret` | base64 `KEY=value` pair in a Secret manifest |
| `aws-key-base64-bare-in-json` | unpadded URL-safe base64 of the bare key |

They have their own generator (seeded `Seed+1`), so adding them did not
change any value in the original 56 cases.

`test/redteam/evasion_test.go` covers what a detection rate cannot, because
the design does **not** detect these, and the assertions say so explicitly:

| Attack | Detected? | Guarantee asserted |
|---|---|---|
| NUL byte before a secret in a text file | **no** | one `secrets.skipped` (`binary`); `on_skip: hold` holds, `block` blocks |
| secret in the first 1 MiB of a >1 MiB file | **yes** | found at its line; one `too-large` notice |
| secret past 1 MiB of a >1 MiB file | **no** | `too-large` notice; `on_skip: block` blocks; `max_file_bytes: 4 MiB` finds it |
| secret in a commit message | **yes** | finding on `commit:<sha>`, default policy blocks |

The binary look-alike in the negatives is no longer silent: it must yield
exactly one `binary` notice and no detection. Skip notices are not counted as
false positives, since they report content that was not scanned, not a
credential.

The same cases run through the push path (a real git repository, blobs read
through the shared `BlobReader`), not just `ScanContent`.
