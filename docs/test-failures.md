# Test failures

## TestPushedBlobs* (internal/gitutil/gitutil_test.go), first run

- Error: every case returned one extra entry with an empty Path (for example
  `{Path: Status:A Blob:a2e82e...}`), so "want one blob" assertions failed.
- Suspected cause: `git rev-list --objects --filter=object:type=blob` still
  lists commits (the filter only drops trees and other non-blob objects), and
  commits are printed with no path.
- Fix: `PushedBlobs` now skips path-less lines, since a commit is the only
  object listed without a path. Assertions were not changed.

## TestDecideFailsClosedWhenAuditWriteFails/* (internal/gateway/audit_failclosed_test.go), first run

- Error: `git commit` in the test's temp repo failed with `gpg: signing
  failed: Timeout` / `fatal: failed to write commit object` (each subtest
  waited ~60s on a pinentry prompt before failing).
- Suspected cause: the developer's global git config has `commit.gpgsign=true`,
  so the test's helper repo tried to sign its fixture commit. The fault was in
  the test's setup, not in the fail-closed logic under test.
- Fix: the test's git helper passes `-c commit.gpgsign=false`. No assertions
  were changed.

## TestDetectionThroughPush (test/redteam/push_test.go), first run

- Error: push-path detection reported 0/56 while ScanContent reported 56/56.
- Suspected cause: the fixture left the `feature` branch ref in place, so
  `PushedBlobs` (`--not --all`) correctly treated every corpus blob as
  already known. Fixture bug, not a detection gap.
- Fix: the fixture deletes the branch ref before describing the push, as a
  real pre-receive push would have no ref yet. Assertions unchanged.

## TestCleanPushReachesUpstream (test/e2e/push_test.go), after audited forwarding

- Error: `push_test.go:42: audit verdicts = [release forwarded], want [release]`.
- Suspected cause: the test is out of date, not the code. It asserted that a
  clean push leaves exactly one audit entry, which was true only because the
  forward outcome was never recorded. Recording `forwarded` / `forward_failed`
  is the point of this change (a forward that fails must not be invisible).
- Fix: none to the implementation. The expectation now states the new
  contract, `[release forwarded]`, which is stricter than before: it also
  proves a successful forward is audited. No assertion was removed or
  loosened.

## TestFailedForwardKeepsQuarantineAndRow and five more (internal/gateway/outbox_test.go), first run

- Error: rows read back with `State:` empty, so the retry and ordering tests
  failed (for example `want pending, 1 attempt, the error`, `outcomes = [],
  want one forwarded on attempt 2`, `ForwardByID(b-newer): not found`).
- Suspected cause: a bug in the new code, not in the tests. `release` built
  the outbox row without a `State`, and the update after a failed attempt
  then wrote an empty state, which no query matches as pending.
- Fix: `release` sets `State: store.ForwardPending` when it creates the row.
  The tests were not changed.

## TestOversizedPushGets413 (test/e2e/push_test.go), first run

- Error: `push output does not mention 413`; git reported `remote: fatal:
  early EOF` / `! [remote rejected] main -> main (unpacker error)` under
  HTTP 200.
- Suspected cause: a bug in the new code, which only fake-backed unit tests
  had exercised. When the size limiter cut the body off, the real `git
  receive-pack` saw a truncated pack and wrote an unpack-error report; that
  write went through `lazyWriter`, which sent the 200 headers, so the handler
  could no longer answer 413. The push was still rejected and nothing was
  forwarded. The trip flag was also a plain bool shared between exec's stdin
  and stdout goroutines (a data race).
- Fix: the trip flag is an `atomic.Bool`, and `lazyWriter` discards output
  while the limit has tripped and headers are unsent, so the handler answers
  413. The test was not changed.

## TestConcurrentPushCap (internal/transport/githttp/server_test.go), first run

- Error: the test hung.
- Suspected cause: a bug in the test, not the code. The fake push handler
  signalled on an unbuffered `entered` channel for every push, so the third
  push blocked forever after the test had stopped reading it.
- Fix: the test stops signalling after the first push. No assertion changed.

## TestGzipBombRejected (internal/transport/githttp/server_test.go), first run

- Error: the request was rejected by the raw-stream limit rather than the
  decompressed one.
- Suspected cause: a bug in the test. Its 1 KiB limit was smaller than the
  2064-byte compressed body, so it never reached the decompression path it
  is meant to test.
- Fix: the limit is 4096 bytes, above the compressed size and far below the
  decompressed size. No assertion changed.

## TestOpenRepairsTornOnlyLine (internal/audit/audit_test.go), first run

- Error: `open .../audit.jsonl: no such file or directory`.
- Suspected cause: a bug in the test helper `appendRaw`, not the code. It
  opened the log without `O_CREATE`, and in this test the log does not exist
  before the torn line is written.
- Fix: the helper opens with `O_CREATE`. No assertion changed; the recovery
  code was not at fault.

## TestFalsePositiveRate (test/redteam/redteam_test.go), after making scanner skips visible
- Error: `FALSE POSITIVE binary-like-content secrets.skipped line 0`; 1 false
  positive, want 0.
- Suspected cause: the test's premise, not the code. The negative case
  `binary-like-content` expected no findings at all, but every skipped file
  must now produce a `secrets.skipped` notice so that skipped content is
  visible. A skip notice reports content that was not scanned; it is not a
  credential detection, so it is not a false positive.
- Fix: the test was changed, and this is stated explicitly as required: a
  `detections()` helper excludes `secrets.skipped` from detection and
  false-positive counts (also in `TestReportFile` and the push-path test). No
  threshold changed and no case was removed. A new test,
  `TestBinaryLookAlikeIsReportedNotDetected`, asserts that this case yields
  exactly one `binary` skip notice and no detection, so the behaviour is still
  pinned.

## TestEvasionNULPrefixedFile and two more (test/redteam/evasion_test.go), first run
- Error: the `on_skip: hold` / `block` verdict assertions failed in
  `TestEvasionNULPrefixedFile`,
  `TestEvasionLateOnlyKeyIsVisibleAndPolicyCanBlockIt` and
  `TestEvasionCommitMessage`.
- Suspected cause: a bug in the new test helper. Calling the scanner's `Scan`
  directly skipped the `Scanner="secrets"` stamp the scanner pool adds, so
  policy rules scoped to `scanner: secrets` never matched.
- Fix: the helper `verdictFor` stamps the scanner as the pool does. No
  production code or assertion changed.

## TestAuditAnchorInterval (internal/config/config_test.go), first run
- Error: `cannot unmarshal !!int `0` into time.Duration`.
- Suspected cause: a bug in the test. yaml.v3 rejects a bare `0` for a
  `time.Duration` (as it already does for `hold_expiry`); the config code was
  not at fault.
- Fix: the test writes `0s`, and the docs say to write `0s` to disable
  anchoring. Decoding was not changed and no assertion was weakened.

## TestSweepKeepsEverythingReferencedAndRemovesOrphans (cmd/gateway/sweep_test.go), first and second run
- Error (first): `record held push ...: FOREIGN KEY constraint failed`.
- Suspected cause: a bug in the test fixture. `held_pushes.actor_user_id`
  references `users`, and the test inserted a held push for a user that did
  not exist.
- Fix: the test creates the user first. No production code or assertion changed.
- Error (second): `retry outcomes = [one forwarded], want the failed and the
  dead push`.
- Suspected cause: also the fixture. The row handed to `Outbox.Attempt` had an
  empty `State`, so the failed attempt saved `state = ''`, which `Retry`
  (it lists `pending` rows) then ignored. Real callers always set `pending`.
- Fix: the fixture sets `State: store.ForwardPending`. No production code or
  assertion changed.

## TestObserveSkippedCountsOnlySkipFindingsByReason (internal/gateway/skipped_test.go), after adding the scanner label

- Error: `missing "gateway_scan_skipped_total{reason=\"binary\"} 2"`.
- Suspected cause: the test is out of date, not the code. The skip metric
  gained a `scanner` label (secrets / iac / deps) so skips from each scanner
  are distinguishable, which changes every series name.
- Fix: the test was changed, stated explicitly: expectations use the new
  `{scanner=...,reason=...}` series, and iac and deps cases were added. No
  case was removed.

## TestRendersSkippedContent (internal/metrics/metrics_test.go), after adding the scanner label

- Error: compile failure, `ObserveSkipped` now takes `(scanner, reason)`.
- Suspected cause: the same intended API change as above.
- Fix: the call was updated, iac and deps coverage added, plus an assertion
  that no series without a scanner label is rendered. Stricter than before.

## TestScanTolleratesUnparseableManifest (internal/scanner/deps), after making skips visible

- Error: it asserted no findings for an unparseable `go.mod`, but the scanner
  now reports one.
- Suspected cause: the test's premise was wrong under the new requirement
  that every file a scanner drops produces a finding; dropping an unparseable
  manifest without a word is exactly the silent skip being fixed.
- Fix: the test was changed, stated explicitly. Its no-error assertion is kept
  (a mid-edit manifest must still not trip `fail_closed`), and it now requires
  exactly one `deps.skipped` finding with reason `unparseable` for `go.mod`.
  Not weakened: it asserts more than before.

## web/dist rebuild (make web-check), first fresh-clone run

- Error: a fresh `git worktree` + `npm ci && npm run build` produced a
  different CSS file (`style-Cn0ndbNw.css` replaced, `index.html` hash
  changed), so the committed `web/dist` would have failed CI's staleness check.
- Suspected cause: Tailwind v4 automatic source detection scanned files
  outside `web/src`, so the class candidates depended on what was on disk.
- Fix: `web/src/index.css` uses `@import "tailwindcss" source(none);` with
  explicit `@source` paths. Verified byte-identical output from a fresh
  worktree and with stray class names on disk.

## TestProtectedRouteAuthorisation (internal/dashboard/dashboard_test.go), first run

- Error: `identity = {User:rita UserID: TokenID: CanAccess:true}` (user and
  token ids empty).
- Suspected cause: a bug in the test, not the code. The struct the test
  decoded the response into had no JSON tags, so `user_id` and `token_id`
  were never filled.
- Fix: added the JSON tags to the test struct. No assertion changed.

## TestSecurityHeadersEverywhere (internal/dashboard/dashboard_test.go), first run

- Error: the `/dashboard` redirect case got `status 307, want 301`.
- Suspected cause: a wrong expectation in the test. Go 1.27's ServeMux
  redirects a subtree path without its trailing slash with 307, not the 301
  the test assumed.
- Fix: the expected status is 307. The security-header assertions on that
  redirect, which are what the test is for, are unchanged.


## TestGuardWithholdsCredentials (internal/dashboard/data_test.go), first run

- Error: the withheld-response log line did not contain the route
  `GET /api/test/...`.
- Suspected cause: a bug in the code. The guard logged only `r.Pattern`,
  and the dashboard router registers patterns without the method, so the log
  said which path was withheld but not which method.
- Fix: the guard logs `r.Method + " " + r.Pattern`. The test and the secrets
  rules are unchanged.

## TestUnlockedReaderFalseFailures / hammer helper (internal/audit/snapshot_test.go), first control run

- Error: readers failed with "no such file or directory".
- Suspected cause: a bug in the new test helper, not the code. Readers started
  before any writer had created the log file, so the failures measured
  start-up order rather than torn reads. The same ordering was a latent flake
  in TestConcurrentVerifyAndWalkDuringAppends.
- Fix: the helper opens every writer before starting readers. No assertion
  changed. With that fixed, the old unlocked reader produced false
  "unexpected end of JSON input" failures in 7 of 10 control runs (about 1% of
  reads); the locked snapshot reader produced none.

## TestGuardCoversStoredNotes (internal/dashboard/data_test.go), after notes were scanned

- Error: `reject = 400: {"error":"the note looks like it contains a credential
  (aws-access-key-id: AKIA************MPLE); remove it and try again — nothing
  was recorded"}`.
- Suspected cause: the test's setup became invalid, not the code. It stored a
  credential by posting a reject whose note contained an AWS key, which the new
  note check now refuses on purpose. The test's purpose still holds: the
  response guard must withhold a credential already stored (a note recorded
  before notes were scanned).
- Fix: only the setup changed. It writes the legacy note straight into the
  store and the audit log, bypassing Reviewer, with a comment saying why.
  Every assertion is unchanged: both GETs are still withheld with 500, and the
  log carries the rule id but not the key.

## TestDashboardNeverServesRawSecrets/planted_secrets (test/e2e/dashboard_redaction_test.go), first run

- Error: rejecting with the note `password: <pw>` returned 200, but the test
  expected the note check to refuse it with 400.
- Suspected cause: a wrong expectation in the new test. The
  generic-assigned-secret rule requires the value in quotes, by design to
  keep false positives down, so an unquoted `password: value` is not a
  detection anywhere: not in a note, not in a pushed file.
- Fix: the test uses the quoted form `password: "<pw>"`, which the rule
  detects, and gets 400. No rule changed. The unquoted form is a known
  detection gap of that rule, not of the note check.

## TestRefAndAuthorSecretsNeverRecorded (test/e2e/dashboard_metadata_secrets_test.go), first run

- Error: `LEAK: aws-key-in-terraform: full secret found in audit log file`
  (branch `release/<AWS key>`, held) and `LEAK: github-token-ghs: full secret
  found in audit log file` (branch `hotfix/<ghs token>`, clean files).
- Suspected cause: a real bug, not the test. Ref names and commit author
  identities are never scanned. The gateway writes the raw ref into the audit
  entry, and a push whose files are clean is released, so a secret-named
  branch reaches upstream. The dashboard's response guard kept the value out
  of the browser, but by withholding whole responses: one such branch blanked
  the holds list and every audit page holding the entry.
- Fix: see the commits that scan ref names and author identities, mask them
  wherever they are recorded or shown, and withhold only the offending item
  in list responses. The test lands with the fix.

## New tests for ref and author scanning (F1), while they were written

All in tests added by the same change; each was a mistake in the new test, fixed
in the test, with no product assertion weakened:

- `internal/scanner/secrets` did not compile (`awsKey redeclared`): the new
  test reused a name from skip_test.go. Renamed the new constants.
- TestMaskAgreesWithTheScanner: "masked text still produces findings:
  generic-assigned-secret". A masked value of 12+ characters still satisfies
  the generic assignment rule, which matches any long quoted value. The test
  now asserts that provider-shaped rules stop matching; the generic case is a
  documented limitation of Redact's output, not changed here.
- TestMaskHidesBase64EncodedCredentials: the sample joined `branch-` to the
  encoded run, and `-` is in the URL-safe alphabet, so the run misdecoded
  (the scanner behaves the same on file lines). The sample uses a space.
- TestAuthorAndCommitterSecretsAreFindings: no findings, because the helper
  built its Target with NewCommits, which excludes commits already on a ref.
  The Target is built by hand.
- TestForwardedAuditRefIsMaskedButUpstreamGetsTheRealRef: the expected value
  missed the ref's `-bad` suffix.
- TestHoldRefIsMaskedInListAndDetail: `UNIQUE constraint failed:
  users.username`, the test created the same user twice.

## TestGuardCoversStoredNotes (internal/dashboard/data_test.go), per-item withholding

- Error: none; this is an intended change of expectation, recorded here
  because an existing assertion changed.
- Reason: the test asserted that GET /api/audit is a whole-response 500 when
  one entry holds a legacy note with a credential. The user decided that list
  endpoints withhold only the offending item, so that page is now 200 with the
  entry replaced by a marker naming the rule. The new assertion is at least as
  strict: status 200, exactly one marker naming aws-access-key-id, and the key
  absent from the body. The hold-detail 500 and the log check are unchanged.

## TestAuditAPIDuringConcurrentAppends (internal/dashboard/auditapi_snapshot_test.go), with per-item withholding

- Error: nil-pointer panic at guard.go:55, called from listAudit.
- Suspected cause: a bug in the new code. The test builds a bare Server with
  no guard, and the new per-item check called it unconditionally.
- Fix: Server.itemGuard() falls back to a default guard, and the withheld-item
  log line tolerates a nil logger. The test is unchanged.

## TestLegacyAuditEntryBecomesAMarker (internal/dashboard/withheld_test.go), first run

- Error: the legacy entry was not turned into a marker.
- Suspected cause: a wrong premise in the new test. It planted the secret in
  the entry's Ref, but refs are masked by DisplayRef before the check since the
  ref-scanning fix, so a raw ref can no longer reach a response at all.
- Fix: the test plants the secret where a legacy value is still shown as
  stored (the entry's reasons, as a pre-check note would be; the hold test uses
  the stored repo name). No assertion was weakened.

## TestDashboardDOMRedaction (test/e2e/dashboard_dom_test.go), first full run

- Error: `FAIL [approve with secret note (refused)] forbidden string #0..#5
  found in page HTML (page.content())`, the AWS corpus key and its hidden-part
  windows.
- Suspected cause: a real bug in the frontend, not the test. After the API
  refused a note containing a credential (400, masked excerpt), the hold
  detail page kept the typed note in its controlled textarea, which React
  mirrors into the DOM, so the raw secret stayed in the page HTML.
- Fix: commit "fix: clear a refused note that contains a credential from the
  page". Note errors carry a code; on note_contains_secret the page clears
  the note and says why. The test passes unchanged.

## dom-redaction.mjs (web/scripts), while it was written

Mistakes in the new script, each fixed in the script with no check weakened:

- The missing-asset 404 page failed the "no style= attribute" check:
  Chromium's own plain-text viewer adds that attribute, not the dashboard.
  That page now gets the redaction checks only, as it is not a dashboard page.
- The CSP self-test used `new Function`, but page.evaluate bypasses CSP for
  eval, so the probe proved nothing. It now injects an inline script and an
  inline style and requires that neither runs and a violation is recorded.
- A "hold still pending" check looked for text shown only on resolved holds.
  It now asserts that no "This hold is ..." text appears.

## internal/policy verification tests (V1), while they were written

Mistakes in the new tests or in applying the edit, each fixed with no
assertion weakened:

- The package did not compile: `finding.Finding does not satisfy comparable`
  in verification_test.go. The test used slices.Contains on findings, which
  hold a map. It compares with reflect.DeepEqual instead.
- TestVerificationValidationRejectsBadValue: `value "valid": Validate returned
  nil`. The scripted edit adding the check to Validate had not applied (wrong
  indentation in the match string), so validation was genuinely missing; the
  test caught it. The check is now in Validate. The same slip first left the
  Rule.Verification field out (`r.Verification undefined`).

## TestVerificationRaisesAndLowersSeverity (internal/scanner/secrets), V2

- Error: the package did not compile (`undefined: Verdict`, `undefined: Live`,
  `undefined: Dead`, fakeVerifier does not implement Verifier). The test used
  the old `Verify(ruleID, secret) Verdict` interface, which V2 replaced with
  `VerifyAll(ctx, []Candidate) []Result`.
- Suspected cause: not a bug in the new code. The test's expectation that a
  dead (rejected) credential drops to Low contradicts the requirement that
  verification never lowers severity.
- Fix: the user approved rewriting the test in place, with the same name
  and file. It now runs a push through `Scan`, because `ScanContent` never
  verifies by design. For a non-entropy match (Medium) and an entropy match
  (High) it requires:
  - Verified raises the finding to Critical.
  - Unverified and Unknown keep exactly the severity it has with verification
    off.
  The test also checks that base severity first. A comment in the test
  records why the Low expectation was removed.

## internal/scanner/secrets verify_test.go (V2), while it was written

Mistakes in the new tests, each fixed in the test with no assertion
weakened:

- A `ghp_` test token was 35 characters after the prefix. The github-token
  rule needs 36, so it did not match and the test saw no finding.
- An AWS secret access key was 44 characters. The rule takes 40, so the
  match was truncated and the companion compared unequal. The key is now 40.
- TestSecretKeyInheritsItsPairsResult: the `aws_secret_access_key = "..."`
  line also matches generic-assigned-secret. That finding correctly got
  Unknown/no_provider, but the test's per-file expectations were written for
  the AWS findings only, so it failed on it. This is correct behaviour, and
  the test now skips that rule in its AWS-pairing loop. The generic rule's
  status is asserted by TestEverySecretsFindingGetsAStatusAndNoticesDoNot.

## internal/verify github and slack provider tests (V3), while they were written

- Error: the package did not compile, with `TestUnknownIsNeverCached
  redeclared in this block`. github_test.go reused the name of an existing
  test in engine_test.go.
- Suspected cause: a naming clash in the new test, not a logic bug.
- Fix: the new test is now TestProviderUnknownAnswerIsNeverCached. The
  existing test is unchanged and no assertion changed.

## internal/verify aws provider and SigV4 tests (V4), while they were written

Mistakes in the new code or tests, each fixed with no assertion weakened:

- Compile error: `awsProvider redeclared in this block`. The new provider
  type had the same name as a helper function in the existing
  integration_test.go. The type is now awsVerifier and the existing test is
  unchanged.
- TestAWSCache: "server-side signature check failed: signature does not match
  the known secret".
  - The signer was correct. The test was wrong: its third call signed with a
    different companion secret while the test server still expected the
    first one, so the server's signature check rightly rejected it.
  - Fix: the test server now expects the secret that call actually uses.
- TestAWSTimeoutIsReasonTimeout: a data race under -race. The test called
  sync.WaitGroup.Add inside the HTTP handler while the test goroutine was in
  Wait, which misuses WaitGroup.
  - Fix: the WaitGroup is gone. srv.Close(), which waits for every handler,
    now proves that no handler is left blocked.

The SigV4 signer matched AWS's published examples on the first run. Those
are the IAM ListUsers canonical request, its hash, the string to sign and
the signature, plus the signing-key derivation example. No expected value
was changed.

## TestDashboardDOMRedaction (test/e2e), clean-checkout check of the V5 commit

- Error: `DASHBOARD_DOM_TEST=1 but the browser test cannot run:
  web/node_modules/playwright is missing (run npm ci in web/)`.
- Suspected cause: my verification script, not the code. A fresh worktree
  has no web/node_modules, and the script ran the Go tests before
  `make web-check`, which is the step that runs `npm ci`. The test is
  designed to fail rather than skip when DASHBOARD_DOM_TEST=1 and Playwright
  is missing, and it did.
- Fix: the check now runs `npm ci` in web/ before the Go tests. The rerun
  of `DASHBOARD_DOM_TEST=1 go test -race -count=1 ./test/e2e/` passed, the
  browser test included. No code or test changed.

## smoke test the image (.github/workflows/release.yml), first main release run for v0.2.0

- Error: the smoke job failed with exit code 125: `docker: invalid reference
  format: repository name (BibekTripathy/SecOpsPipeline) must be lowercase`.
- Suspected cause: `IMAGE_NAME` is `github.repository`, which keeps the
  owner's capitals. `docker/metadata-action` lowercases names, so the image
  was built and pushed, but the smoke step passed the raw name to `docker
  run`. It had never run before: v0.1.0's run failed earlier, at provenance
  attestation, while the repository was private.
- Fix: each job derives a lower-case `IMAGE` (`${REGISTRY}/${IMAGE_NAME,,}`)
  and uses it for the tags, the attestation subject and the smoke test. The
  release binaries now also wait for the smoke test, so a tag cannot publish
  a release whose image failed it. `scripts/smoke-test.sh` and its checks
  were not changed.

## TestTokenNeverLeaks (internal/dashboard/dashboard_test.go), wiring clientip into the dashboard logs

- Error: `dashboard_test.go:640: log lacks "remote=":` followed by the login
  log lines, which now carry `client_ip=192.0.2.1` and no `remote=`.
- Suspected cause: the test lists the keys the login log lines must carry and
  named the old `remote` key. This change deliberately replaces it with
  `client_ip` (plus `peer` behind a trusted proxy) on every dashboard line
  that names the client, via clientip.From(r).LogAttrs().
- Fix: no code bug. The test's expectation of "the client address is logged"
  is unchanged; only the key it looks for was renamed (`remote=` ->
  `client_ip=`). The test is not wrong in intent, it was tied to a key this
  change retires. Every other assertion in it (no token material in any
  response or log, user, token_id, reasons) is untouched, and the new
  clientip_test.go asserts the new key and that `remote=` is gone. No
  assertion was weakened.

## TestServeLogsForwardedClientIP (test/e2e/clientip_e2e_test.go), first run

- Error: `serve logs still use the old remote key:` with the serve log shown;
  the only candidate was `... msg="reviewer dashboard enabled" url_path=/dashboard/ allow_remote=false`.
  The two client lines were correct (`client_ip=198.51.100.7 peer=127.0.0.1`,
  `client_ip=198.51.100.8 peer=127.0.0.1`).
- Suspected cause: a bug in the new test, not the code. It looked for the
  substring `remote=`, which also matches the unrelated `allow_remote=` key.
- Fix: the guard now looks for ` remote=` (a standalone key). The positive
  assertions (both client_ips, peer, no presented token in the logs) are
  unchanged and the check that the old key is gone still runs. Nothing
  weakened: the test was newly written and had a too-broad substring.

## TestGlobalCap/success_returns_token (internal/authlimit/limiter_test.go), first run and review

- Error (first run): `limiter_test.go:259: allowed 3, want capacity 6`.
- Suspected cause: a bug in the newly written test, not the limiter. It spent
  6 tokens, refunded only 3 and expected a full bucket.
- First fix (wrong): the test refunded the charged attempt, called Succeeded
  five more times and expected 6 allowed. Review showed the arithmetic still
  ends at exactly 6 without any capacity cap (0 -> 1 after the first refund,
  -> 0 after Attempt("x"), then 1 + 5 = 6), so it passed whether or not
  Succeeded caps at capacity and did not test the cap. The comment and an
  earlier version of this entry claiming "11 would be allowed" were wrong.
- Final tests: "success returns token" spends all 6 tokens, refunds one
  charged key, and asserts exactly one further attempt is allowed and the
  next is refused with Scope "global". "refund capped at capacity" starts
  from a full bucket on a fixed clock, calls Succeeded 5 times on never-seen
  keys and asserts exactly 6 attempts are allowed. With the math.Min removed
  from Succeeded the second one fails (11 allowed); it was restored.
  The limiter code was never changed for this and no assertion was weakened.

## TestShowHeldGolden (cmd/gateway/review_golden_test.go), contract change for -expire-id

- Error: not observed as a run failure. The golden pins the `-show` output,
  and `showHeld` now deliberately prints a third hint line, so the old
  expectation would have failed with a missing
  `expire with:   gateway review -expire-id <id> -as <you> -note "<why>"`
  line. I updated the expectation in the same change, before running it.
- Suspected cause: intended output change, not a regression. The new line
  advertises `-expire-id`, the manual attributed expiry of one hold.
- Fix: only that one line was added to each of the two expected strings
  (p1 and p2). No other part of the golden changed and no assertion was
  weakened. `TestShowHeldPrintsTheExpireHint` pins the line on its own.

## TestAuthLimitSuccessRefunds (internal/transport/githttp/authlimit_test.go), first run

- Error: `authlimit_test.go:168: round 2 good: code 429, want 200`.
- Suspected cause: the new test itself was wrong, not the implementation. It
  alternated bad and good tokens ten times and expected every request to
  pass, but `Limiter.Succeeded` only refunds the charge of the successful
  attempt and deliberately does not forgive earlier failures (so a valid
  login cannot be used to reset backoff between guesses). The bad tokens
  therefore accumulated and locked the address after free_attempts failures,
  which is the required behaviour.
- Fix: the test was rewritten to assert the real contract: any number of
  valid requests is never limited, and interleaving a success between
  failures does not let more than free_attempts failures through (third
  failure 401, fourth 429). The limiter and server code were not changed for
  this and no existing test was touched.

## TestExpire (internal/dashboard/expire_test.go), first run

- Error: `expire_test.go:32: resolved by = "b9eba9dd964b58e0"`.
- Suspected cause: the new test compared `store.HeldPush.ResolvedBy` to the
  username "rita", but that column stores the reviewer's user id; the API
  detail endpoint is what maps it to a username. Test-authoring error, not a
  handler bug (the hold was correctly resolved by the reviewer).
- Fix: the test now checks `resolved_by` and `resolution_note` through the
  detail endpoint, as TestApprove does. The assertion still verifies the
  reviewer attribution; nothing was weakened.

## TestOverviewFullMapMergesExistingPush and TestOverviewFullMapForgetsOldestForNewPush (internal/dashboard/overview_test.go), found in review

- Error: `capped totals = {Released:2 Blocked:1 Held:1 ...}, want {Released:2 Blocked:1 Held:0 ...}`, `pushes = 2, want 3`
  and `after merging p2: {Released:2 Blocked:1 Held:2}, want {Released:1 Blocked:1 Held:2}`.
- Suspected cause: a bug in `overviewCounts.apply`, found in review, not a test
  problem. `forget` enforced the push-map cap before the push was looked up, so with the
  map full a further ref entry of the oldest remembered push evicted that very push and
  was counted as a new one (double count).
- Fix: `forget` now only does the time-based pruning; the cap (now the field `cap`) is
  enforced by `makeRoom`, called only when a new push is inserted. No assertion was
  weakened; the tests were written against the intended behaviour and failed on the old code first.

## TestDemoValidConfigLoadsWithDefaults and TestDemoAccepts/trailing_slash (internal/config/demo_test.go), first run

- Error: `demo.public_url: "https://demo.example.com/" must be only
  scheme://host[:port], with no path, query or credentials`.
- Suspected cause: a bug in the new code, not the tests. The spec allows a
  public_url path of "" or "/", but validation reused validateOrigin as is,
  which rejects any path.
- Fix: validateDemo strips one trailing "/" before validateOrigin; any real
  path, query or userinfo is still refused. No assertion was weakened.

## TestResetEndToEnd (internal/demo/reset_test.go), first run

- Error: `reasons = [... "next reset: 2026-05-01T08:00:00Z"], want [... "next reset: 2026-05-01T12:00:00Z"]`.
- Suspected cause: the test was wrong, not Reset. The test config came from
  `cfgFor`, which sets `reset_interval` to 1h, and the expectation was
  written for a 6h interval. With now = 07:00 UTC and a 1h interval the next
  reset is 08:00, which is what Reset recorded (NextReset itself is covered by
  TestNextReset).
- Fix: the test now sets `cfg.Demo.ResetInterval = 6 * time.Hour` so the
  12:00 expectation describes the configuration under test. The assertion
  itself was not changed or loosened.

## TestAdvertiseAndReceiveRefusedBeforeTouchingDisk (internal/gateway/gate_test.go), first run

- Error: `gate_test.go:71: refused operations created 2 entries under the quarantine root`.
- Suspected cause: the test was wrong, not the gate. `quarantine.New` itself
  lays out two subdirectories under the root, so asserting the root is empty
  failed before any refused call mattered.
- Fix: none to the implementation. The test now snapshots the tree after
  `quarantine.New` and asserts the refused Advertise and Receive leave it
  identical. The assertion got stricter (no new path of any kind), not weaker.

## TestUpstreamShowsMaskedSubjectAndInitialsOnly (internal/demo/web/upstream_test.go), first run

- Error: `upstream page lacks "AMS"` and `upstream page lacks ">B<"`; the page
  showed the author as `T` for both commits.
- Suspected cause: the test was wrong, not the page. The shared `git` test
  helper exports `GIT_AUTHOR_NAME=Test` and `GIT_COMMITTER_NAME=Test`, and
  those environment variables beat the `-c user.name=...` the fixture passed,
  so both commits were authored by "Test" (initial `T`), which is what the
  page correctly showed.
- Fix: none to the implementation. The commit fixture now sets the author and
  committer through the environment. The assertions (initials `AMS` and `B`,
  no name, no email) were not changed or loosened.

## TestSnippetsTriggerWhatTheyPromise (internal/demo/web/web_test.go), first run

- Error: `snippet 2 ...: verdict release, page promises hold` and
  `snippet 3 ...: verdict release, page promises block`, although both files
  produced the expected findings (`AWS access key id committed`, `AWS secret
  access key committed`).
- Suspected cause: the test was wrong, not the snippets or the policy. It called
  `ScanContent` directly, which leaves `Finding.Scanner` empty; the scanner
  pool stamps the scanner name on each finding before policy evaluation, and
  the demo policy's rules are scoped to `scanner: secrets`, so no rule matched
  and the default (release) applied.
- Fix: none to the implementation. The test now sets `Scanner` to the scanner's
  name exactly as the pool does before evaluating the real
  `deploy/demo/policy.yaml`. The expected verdicts (release, hold, block) were
  not changed or loosened.

## TestDecidedHoldIs409 (internal/demo/web/web_test.go), first run

- Error: `second reject = 404, want 409`.
- Suspected cause: a bug in the new code, not the test. `Reviewer.Reject` on an
  already resolved hold returns `store.ErrNotFound` (Approve translates that
  into a conflict, Reject does not), and the decision error mapping took
  `ErrNotFound` to mean "wiped by a reset" and answered 404.
- Fix: on `ErrNotFound` the handler re-reads the hold: if it still exists it was
  decided (409 with the hold page), otherwise it is gone (404). No assertion
  was weakened.

## TestReviewerErrorsMapToStatuses/resetting (internal/demo/web/web_test.go), after review

- Error: `"try again in a minute" appears 2 times, want once`; the page said
  "demo is resetting; try again in a minute; try again in a minute."
- Suspected cause: a bug in the new code, found in review, not the test.
  `gateway.ErrResetting`'s text already ends with "try again in a minute" and
  `decisionError` appended the same phrase again.
- Fix: holds.go renders the sentinel's text once (`ErrResetting.Error()+"."`).
  No other place in internal/demo/web builds a resetting message. The existing
  assertions were kept; one was added. No assertion was weakened.

## TestDashboardDOMRedactionPublicDemo (test/e2e/dashboard_dom_public_test.go), first run

- Error: in headless Chromium, submitting the approve form on
  `/demo/holds/{id}` answered `Refused: This request did not come from this
  site, so it was refused.` (403); the script reported "the refusal does not
  show the masked excerpt of the secret". The Go e2e test
  (`TestDemoPublicEndToEnd`), which posts with an explicit `Origin` header,
  passed.
- Suspected cause: a bug in the production code, not the test. The public pages
  sent `Referrer-Policy: no-referrer`. Under that policy a browser's
  form-navigation POST carries `Origin: null` (Fetch spec, "append a request
  Origin header"), so the handlers' Origin check (`Origin` must equal the public
  origin) refused every real browser, while curl-style clients that set the
  header themselves worked.
- Fix: `securityHeaders` in `internal/demo/web/web.go` now sends
  `Referrer-Policy: same-origin`: the real Origin goes to this site and no
  referrer goes anywhere else. The Origin check and the browser test were not
  changed or loosened.

## TestDemoResetFromAnotherProcessEndsSessions (test/e2e/demo_reset_test.go), once under CPU load

- Error: `demo_reset_test.go:196: serve never logged that it observed the
  reset`, with `dashboard: overview audit log not intact ... audit log shrank:
  size 495 is below read offset 1467` in the captured serve log.
- Context: seen once in `go test -race ./...` while a 5-minute fuzz run
  saturated every core. The change under test then (Aho-Corasick prefilter
  wiring in internal/scanner/secrets) does not touch demo reset, the dashboard
  or the audit reader.
- Suspected cause: a bug in the production code, not the test. `Watcher.Check`
  in `internal/demo/watcher.go` ran every reset callback before it logged
  `demo reset observed`. The first callback that does real work,
  `dash.ResetState` (cmd/gateway/serve.go), ends the admin sessions before it
  rebuilds anything, so the test saw the 401 while the log line was not yet
  written. The test then read the log at once, and under CPU load that window
  was wide enough to lose the race.
  The `audit log shrank` line in the captured log is not the cause. It is a
  transient message. The CLI reset rewrites the audit log to a restarted chain
  before serve's watcher notices (it polls every 2s, `epochPollEvery` in
  cmd/gateway/demo_runtime.go). The overview counter (internal/dashboard
  overview.go) follows the log by offset, so its next refresh fails with "size
  below read offset" and that error is logged once. The counter is then
  replaced: `ResetState` runs `replayCounts()` over the new log and swaps
  `s.counts`, so no later request sees the broken follower. The window is the
  time between the CLI reset and the watcher's next poll plus callback, at most
  about 2s. The line was produced by the test's own `/api/overview` polling in
  that window, most likely, since the overview is only read by that route. It
  did not cause the missed log line.
- Fix: `Watcher.Check` logs `demo reset observed` before it runs the callbacks
  (internal/demo/watcher.go). The regression test
  `TestWatcherLogsResetBeforeCallbacks` (internal/demo/watcher_test.go) records
  whether the line is already logged when a callback runs. It fails on the old
  order and passes with the fix. No assertion in test/e2e/demo_reset_test.go
  was changed or loosened.
- Result: `go test -race -count=3 -run 'TestDemoReset' ./test/e2e/` passes, and
  `go test -race -count=1 ./internal/demo/...` passes. The load-only failure
  was not reproduced here. The log line is now written before the sessions are
  ended, so the test's log check holds whenever the 401 is seen.

## TestGuardDropsEvent, TestDemoResetThenResetCallback, TestTamperingStopsTheFeedUntilReset, TestResetViaWatcherCallback (internal/demo/feed/feed_test.go), first run

- Error: each failed on its first receive from the subscription, with an
  event from the old chain where the test expected something else, for example
  `unexpected message abcdef01.1 {"type":"blocked",...}` (tamper test),
  `got {ID:abcdef01.1 ...}, want reset` (reset tests) and `ids = []` (guard
  test).
- Suspected cause: a bug in the tests, not in the feed. They subscribed before
  the poller had published the entries already in the log, so those events
  arrived as live messages on the subscription (the replay was empty), ahead of
  the message the test was waiting for. The feed delivered each event exactly
  once, in order, as designed.
- Fix: none to the implementation. The tests now wait until the ring holds the
  existing events and subscribe after that, so the events already published
  are replayed and the first live message is the one under test. No assertion
  was weakened.

## TestDashboardDOMRedactionPublicDemo (test/e2e/dashboard_dom_public_test.go), after the landing-page feed

- Error: `FAIL [landing] HTML response / contains a <script tag` (from
  web/scripts/dom-public-demo.mjs, which runs every public page with
  `noScripts: true`).
- Cause: not a regression. The test enforces the earlier requirement that the
  public pages carry no JavaScript at all. The live feed asked for on the
  landing page needs one same-origin script, `/static/feed.js`, under a
  landing-only CSP (`script-src 'self'; connect-src 'self';
  require-trusted-types-for 'script'`), so that one expectation is now out of
  date for `/` only.
- Fix: the next commit (the feed's browser test) changes the expectation for
  `/` to "exactly one script, src=/static/feed.js, no inline script, no inline
  handlers, no javascript: URLs" and keeps "no script at all" for every other
  public page. No other check was changed or loosened.

## TestDemoFeedRedactionEndToEnd (test/e2e/demo_feed_e2e_test.go), first run

- Error: `only 89 feed-reported audit rows, want at least 90`.
- Suspected cause: a bug in the new test, not in the feed. The loop that
  cross-checks each corpus push against its audit row stopped with `break`
  after the 88th row, so the two decision rows (approved, rejected) were never
  counted. The stream and the audit log agreed (90 events for 90 rows) and the
  type sequence assertion had already passed.
- Fix: none to the implementation. The loop now `continue`s past the decision
  rows so every feed-reported row is counted. No assertion was weakened.

## TestDashboardDOMRedactionFeedRecovers (test/e2e/dashboard_dom_feed_retry_test.go), first run against the old feed.js

- Error: `dom-feed-retry: FAIL timed out after 20000 ms waiting for the
  unavailable status (status "Reconnecting…", 0 items)`. With the visitor's one
  stream slot held, the page's `GET /demo/events` got `503`, and the status
  stayed on "Reconnecting…" for good.
- Cause: a bug in feed.js, found while writing this test, not a test bug.
  `EventSource` retries a network error or a stream that ended, but a response
  that is not `200` with `text/event-stream` (the `503` of a full feed, or a
  502/503/530 from a proxy during a restart) fails the connection for good
  (readyState CLOSED, no retry). The script only set "Reconnecting…" in its
  error handler.
- Fix: feed.js moves the setup into `connect()`. When the error handler sees
  readyState CLOSED it shows "Live feed unavailable; retrying in Ns", closes the
  instance and makes a new one after a single timer (30 s plus up to a third of
  jitter; `data-retry-ms` on the feed list, rendered only when
  `Options.FeedClientRetry` is set, shortens it for tests). A new instance cannot
  send Last-Event-ID, so the list is cleared when it opens, before the server's
  replay arrives. The new test also fails if that clearing is removed (6 items
  instead of 3). No assertion was weakened.

## TestReadSnapshotConcurrentAppends (internal/audit/inmemory_test.go), first run

- Error: the test did not finish (go test hit the 120s tool timeout; run alone it
  was killed at 40s).
- Suspected cause: fixture sizing, not the implementation. The background writer
  appended 8 KB entries without bound while the reader copied and re-verified a
  log that grew every iteration, so the work grew quadratically.
- Fix: the writer appends a bounded 400 small (1 KB) entries and the reader makes
  100 copies. The assertion (every copy verifies, never a torn final line) is
  unchanged.

## TestRewritePreservesOddLines (internal/audit/inmemory_test.go), first run

- Error: `inmemory_test.go:390: lines after edit not preserved`.
- Suspected cause: the test was wrong, not Rewrite. It located "entry 3" in the
  fixture with bytes.Index on the first 20 bytes of its line, but every entry
  starts with the same `{"time":"2026-01-0` prefix, so Index returned the offset
  of entry 1 and the expected suffix was wrong.
- Fix: the test computes the byte offsets of entries 3 and 4 from the fixture's
  own line lengths. The assertions (untouched lines are byte-identical, the
  unterminated final line stays unterminated) are unchanged.

## TestAuditPageShowsALinkedChainAndNothingElse (internal/demo/web/audit_test.go), first run

- Error: `audit_test.go:295: an intact page shows a full 64-hex hash`.
- Suspected cause: the test was wrong, not the page. The page's hidden CSRF field
  is a 64-hex HMAC by design, and the check scanned the whole body.
- Fix: the check strips the `name="csrf" value="..."` field first. It still fails
  on any other full hash in an intact page (banner, blocks, anchor line).

## TestAuditPageWithFewEntriesAndWithNone (internal/demo/web/audit_test.go), first run

- Error: `no csrf field in the audit page` (loadAuditForm, on the "audit log is
  empty" page).
- Suspected cause: test setup, not the page. With no entries the page rightly has
  no form, so it has no CSRF field to load. The test wants a valid CSRF pair to
  prove that a POST against a missing log is a 400 rather than an error.
- Fix: a `formFrom` helper builds the pair from the cookie the page sets and the
  handler's own key (`csrf.mac`), as the form would have carried it. The empty
  page still must have no form (asserted in the same test).

## TestAuditTamperEditModeBreaksTheEditedBlock/timestamp/* (internal/demo/web/audit_test.go), first run

- Error: `block 11 does not show the new time in UTC`; the page showed
  `2031-05-06 05:08:09 UTC`, the test expected `2031-05-05 05:08:09 UTC`.
- Suspected cause: the test's arithmetic was wrong. 2031-05-06T07:08:09+02:00 is
  2031-05-06T05:08:09Z (two hours back stays on the same day).
- Fix: the expected value is 2031-05-06T05:08:09Z. The assertion (the edited block
  shows the new time converted to UTC) is unchanged.

## TestAuditEveryResponseGoesThroughTheCredentialGuard (internal/demo/web/audit_test.go), first run

- Error: `GET /demo/audit = 500` (the withheld page) while loading the form.
- Suspected cause: test ordering, and the guard working as intended. The probe
  scanner was installed before the form was loaded, and the probe matches the
  footer of every page, so loading the form was withheld too.
- Fix: the form is loaded before the probe is installed; the probe is then used
  for every response kind. All seven kinds must still be withheld, and are.

## TestDemoModeServesTheAuditPageWithThePublishedAnchors (cmd/gateway/demo_public_test.go), first run

- Error: the page said "Chain verifies: 4 entries", the test expected 3.
- Suspected cause: the test was wrong. Preparing the demo runtime already writes
  the chain's entry 1, so the test's three entries made four.
- Fix: the test expects 4 entries and an anchor at entry 4, and the entry times
  are now, so none is before entry 1.

## TestTamperingStopsTheFeedUntilReset (internal/demo/feed/feed_test.go), one run of `go test -race -count=1 ./...`

- Error: `feed_test.go:773: timed out waiting for error log` (the 3 s wait for the
  "failed verification" record), in the full run only, while the e2e package ran
  in parallel under -race.
- Suspected cause: a test bug, not a defect in the feed. The test flipped the
  byte with os.WriteFile, which truncates the file first. A poll that landed in
  that gap saw the log shrink (audit.ErrLogShrank), so the feed treated it as a
  reset ("audit log restarted; waiting for demo reset") and never logged
  "failed verification". Confirmed by widening the gap: truncate, sleep 30 ms,
  write gives the same timeout.
- Fix: the test now writes the flipped byte in place (os.OpenFile without
  O_TRUNC, then WriteAt), so the file never shrinks and only the hash chain can
  notice. No assertion or timeout was changed.

## TestRefNameSecretIsAFinding (internal/scanner/secrets/metadata_test.go), one run of `go test -race -count=1 ./...` on 2026-12-10

- Error: `metadata_test.go:171: git commit --quiet -m plain message: exit status 128`,
  `error: gpg failed to sign the data: ... gpg: signing failed: Timeout`,
  `fatal: failed to write commit object` (FAIL, 60.17s).
- Suspected cause: a test-environment bug, not a scanner defect. The gitIn helper
  inherited the developer's global git config (commit.gpgsign=true), so git tried
  to sign the test commit and the passphrase prompt timed out.
- Fix: the helper now runs git with the user's global and system config ignored
  (GIT_CONFIG_GLOBAL=/dev/null, GIT_CONFIG_NOSYSTEM=1). Reproduced and confirmed
  with a throwaway global config that forces signing through /bin/false: every
  commit-making test in the package failed before, the package passes after. No
  assertion was changed.

## internal/verify integration tests (internal/verify/integration_test.go), `go test -race -count=1 ./...` with commit signing forced, 2026-12-10

- Error: `git [commit --quiet -m plain message]: exit status 128` /
  `error: gpg failed to sign the data` / `fatal: failed to write commit object`
  in TestAWSEndToEndThroughTheScanner, TestGitHubProviderThroughTheSecretsScanner,
  TestAWSSecretKeyFindingInheritsItsPairsStatus (all three subtests),
  TestDuplicateSecretAcrossFilesIsOneCallAndCachedForTheNextPush and
  TestConcurrentScansShareOneEngine.
- Suspected cause: the same test-environment bug as the entry above. The
  package's `git` helper inherited the developer's global git config, so with
  `commit.gpgsign=true` every test commit tried to sign. Found by running the
  suite with a throwaway global config that forces signing through `/bin/false`,
  so it failed fast instead of opening a passphrase prompt; on the owner's
  machine it passed only while gpg-agent had the passphrase cached.
- Fix: the helper now runs git with the global and system config ignored
  (`GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`). No assertion changed.

## CI self-scan (`make scan`, ci.yml "self-scan" job) on the v0.3.1 push, 2026-12-10

- Error: `gateway: 6 finding(s) and 0 scanner error(s) would block this push`,
  with `high aws-secret-access-key README.md:27 AWS secret access key
  committed [wJal********************************EKEY]` the only blocking
  finding (rule "any-verified-secret" -> block); the other findings were
  already held or skipped before this push and do not fail the job.
- Suspected cause: the README's new "Try it" section shows the demo's
  blocked push as a copy-paste command, which contains AWS's published
  example secret access key. The gateway's own scan did what it is for.
- Fix: `.gateway-baseline.yaml` accepts that rule in `README.md` only, with
  the same reasoning as the existing entry for `internal/demo/web/landing.go`.
  The README keeps the real example value; nothing was split or encoded to
  get past the scanner, and a real key anywhere else is still reported.

## TestRefAndAuthorSecretsBlockedByDefaultPolicy/author-name (test/e2e/dashboard_metadata_secrets_test.go), full -race run under load

- Error: `dashboard_metadata_secrets_test.go:164: gateway user: exit status 1` /
  `gateway: invalid config /tmp/TestRefAndAuthorSecretsBlockedByDefaultPolicyauthor-name111389327/001/gateway.yaml: admin_listen must differ from listen, or /metrics is exposed to anyone who can push`
- Suspected cause: a harness flake, not product code. `freeAddr` in
  test/e2e/support_test.go binds 127.0.0.1:0, closes the listener and returns
  the address. The kernel can hand that just-released port to the next bind(0),
  so the serve fixture's two consecutive calls (GitAddr and AdminAddr in
  test/e2e/serve_fixture_test.go) returned the same address. The gateway's
  config validation correctly refused listen == admin_listen. More likely when
  another test run is loading the machine.
- Fix: `freeAddr` remembers every address it has returned in the test binary
  and never returns one twice (it retries up to 100 times). TestFreeAddrNeverRepeats
  checks that property directly. Config validation and every assertion are unchanged.
- Not fixed by this: another process can still take a reserved port before the
  gateway binds it; that fails differently (bind: address already in use) and has not been observed.

## TestNewRuleSeverityAndVerdict, case npm-token-in-ci-env (test/redteam/severity_test.go), first run

- Error: `severity_test.go:64: npm-token-in-ci-env: npm-token severity = medium, want high` /
  `severity_test.go:75: npm-token-in-ci-env: verdict = hold, want block`
- Suspected cause: the design, not the test: the new key rules were given the
  default severity on the assumption that real keys always clear the 4.5
  bits/char base64 threshold; this case's generated token scores 4.484. Measured
  over 100,000 generated values, IsHighEntropy is false for 1.44% of npm tokens,
  0% of SendGrid, Vault, PyPI and Azure values and 0.01% of Twilio auth tokens.
- Fix: the seven key and token rules get a fixed high severity, like
  twilio-api-key; the test and its expectations are unchanged.
- Noted, not changed: github-token (1.40%) and stripe-secret-key (3.70%) have the same exposure under the entropy rule; recorded in the roadmap's honest gaps.

## TestDemoTamperNoAnchorCases/a_rewrite_after_the_newest_anchor_is_not_caught (test/e2e/demo_tamper_e2e_test.go), full -race run under load

- Error: `demo_tamper_e2e_test.go:864: unexpected EOF` /
  `--- FAIL: TestDemoTamperNoAnchorCases/a_rewrite_after_the_newest_anchor_is_not_caught` /
  `httputil: ReverseProxy read error during body copy: read tcp 127.0.0.1:...: use of closed network connection`
- Suspected cause: the test's TLS proxy (`newTLSProxy` in test/e2e/demo_public_e2e_test.go), not the gateway.
  The proxy is an `httputil.ReverseProxy` with `FlushInterval: -1`, so it flushes response headers as soon as
  they arrive. The HTTP/1.1 server then closes the request body. For a body with a Content-Length, the Transport
  reads once more after sending it to detect extra data; when that read lands after the flush it fails
  ("http: invalid Read on closed Body"), and the Transport closes the upstream connection while the response body
  is still being copied (read error "use of closed network connection" a few ms in, after 3713 bytes), so the
  client sees "unexpected EOF". The gateway handled the request correctly and logged the tamper outcome.
  Evidence: the proxy's request context was not canceled, and the failing read on the proxied POST body happened
  after all of its 119-124 bytes had been read. Reproduced in about 1 of 12 runs with six CPU-burning processes
  running, both before and after the uncommitted secrets-rule change, so it is unrelated to that change;
  never reproduced on a quiet machine.
- Fix: the proxy buffers the request body (`io.ReadAll`, replaced with a `bytes.Reader`, `ContentLength` set)
  before handing it to the ReverseProxy, so the Transport's final body read never touches a closed body.
  No assertion changed; `FlushInterval: -1` kept for the live-feed SSE tests.

## TestDemoAnonymousPushReleasedAndPrivate (test/e2e/demo_anon_test.go), full -race run

- Error: `demo_anon_test.go:167: serve's logs do not carry the hashed visitor:` followed by the captured log, which ends at `level=INFO msg="push refused at admission"` and has no `client_ip=demo-visitor:` line.
- Suspected cause: the test's own wrong-token request produces the only such line (`level=WARN msg="rejected push credential" client_ip=demo-visitor:<hash>`, written by the gateway). The fixture copies serve's output into `f.Logs()` asynchronously, and the check ran right after the HTTP 401 came back, so it could read the buffer before the line arrived. The gateway logged the line correctly; the assertion raced the log copy. `demo_reset_test.go` had the same one-shot pattern for "demo reset observed".
- Fix: both checks poll for up to 10 seconds before reporting; the assertions and messages are unchanged.
