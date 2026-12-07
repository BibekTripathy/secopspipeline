package e2e

// TestDashboardDOMRedactionTamper is the browser test of the audit chain tamper
// page of the public demo (web/scripts/dom-tamper.mjs): headless Chromium
// opens /demo/audit, tamper with a copy of the log using the KEYBOARD ONLY, and
// must see the broken link turn red with a one-sentence explanation. Its name
// starts with TestDashboardDOMRedaction so that CI's -run pattern runs it, under
// the same prerequisite rules as the other browser tests (DASHBOARD_DOM_TEST=1
// turns a missing prerequisite into a failure, PW_CHROMIUM_PATH names a Chromium
// binary).
//
// The fixture is the real `gateway serve` in demo mode with the shipped policy,
// behind the TLS proxy, with audit.anchor_interval: 1s: the log holds real
// entries (releases, forwards, a block, holds, an approval and a rejection) and
// a real anchor covering the newest one has been published and is shown before
// the script starts, so the recompute run is deterministic. The recomputed
// hashes the script expects are computed here, not by the page. The real log's
// sha256, size, mtime and inode must be the same after the whole browser
// session as before it.

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDashboardDOMRedactionTamper(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if why := domPrereq(root); why != "" {
		if os.Getenv("DASHBOARD_DOM_TEST") == "1" {
			t.Fatalf("DASHBOARD_DOM_TEST=1 but the browser test cannot run: %s", why)
		}
		t.Skipf("browser DOM test skipped: %s (set DASHBOARD_DOM_TEST=1 to make this a failure)", why)
	}

	f := newDemoServeFixtureWith(t, demoServeOptions{
		ShippedPolicy: true, TLSProxy: true,
		TopExtra: "audit:\n  anchor_interval: 1s\n",
	})
	seed := seedTamperLog(t, f)
	env := newTamperEnv(t, f, seed.Specs)
	reader := f.Proxy.newVisitor(t)
	n, _ := waitAnchoredHead(t, f, reader)
	entries := env.learn()
	if len(entries) != n || n < 8 || n > 30 {
		t.Fatalf("the log has %d entries (page: %d), want 8..30", len(entries), n)
	}

	// The strict default CSP, as every non-landing page sends it.
	csp := reader.get("/demo/upstream").Header.Get("Content-Security-Policy")
	if csp == "" || strings.Contains(csp, "script-src") {
		t.Fatalf("/demo/upstream CSP = %q, want the strict default", csp)
	}
	if got := reader.get("/demo/audit").Header.Get("Content-Security-Policy"); got != csp {
		t.Fatalf("/demo/audit CSP = %q, want the same as /demo/upstream: %q", got, csp)
	}

	// --- forbidden strings: corpus secrets, and everything private in the log ---------
	var strs, labels []string
	for _, s := range seed.Specs {
		strs = append(strs, s.Raw)
		labels = append(labels, s.Name+" (full secret)")
		for i, w := range s.Windows {
			strs = append(strs, w)
			labels = append(labels, s.Name+" (hidden-part window "+strconv.Itoa(i)+")")
		}
	}
	for _, w := range append(append([]string{}, env.words...), seed.Notes...) {
		strs = append(strs, w)
		labels = append(labels, "private log value")
	}
	tmp := t.TempDir()
	secretsFile := filepath.Join(tmp, "secrets.json")
	writeJSON(t, secretsFile, strs)

	type entryRef struct {
		Seq  int    `json:"seq"`
		Hash string `json:"hash"`
	}
	var refs []entryRef
	for i, e := range entries {
		refs = append(refs, entryRef{i + 1, e.Hash})
	}
	const editK, recomputeK = 3, 2
	const value = "forged-ok"
	expectFile := filepath.Join(tmp, "expect.json")
	writeJSON(t, expectFile, map[string]any{
		"csp":     csp,
		"entries": refs,
		"edit": map[string]any{
			"k": editK, "field": "verdict", "value": value,
			"recomputed": expectEdit(entries, editK, "verdict", value),
		},
		"recompute": map[string]any{
			"k": recomputeK, "field": "verdict", "value": value,
			"published": entries[n-1].Hash,
			"now":       expectRechain(entries, recomputeK, "verdict", value, n),
		},
	})

	// --- run the browser script --------------------------------------------------------
	ctx, cancel := context.WithTimeout(context.Background(), domScriptTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", filepath.Join("web", "scripts", "dom-tamper.mjs"))
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		"PUBLIC_URL="+f.Proxy.URL,
		"SECRETS_FILE="+secretsFile,
		"EXPECT_FILE="+expectFile,
	)
	var stdout, stderr syncBuffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	runErr := cmd.Run()
	elapsed := time.Since(start)

	outS := scrubForbidden(stdout.String(), strs)
	errOut := scrubForbidden(stderr.String(), strs)
	if ctx.Err() != nil {
		t.Fatalf("browser script timed out after %v\nstderr:\n%s", domScriptTimeout, errOut)
	}
	if runErr != nil {
		seen := map[int]bool{}
		for _, m := range forbiddenIndex.FindAllStringSubmatch(errOut, -1) {
			if i, _ := strconv.Atoi(m[1]); i < len(labels) && !seen[i] {
				seen[i] = true
				t.Errorf("forbidden string #%d is %s", i, labels[i])
			}
		}
		t.Fatalf("browser script failed: %v\nstderr:\n%s\nstdout:\n%s", runErr, errOut, outS)
	}
	var summary struct {
		OK                    bool `json:"ok"`
		PagesChecked          int  `json:"pagesChecked"`
		Responses             int  `json:"responses"`
		ResponseBodiesChecked int  `json:"responseBodiesChecked"`
		CSPViolations         int  `json:"cspViolations"`
	}
	if err := json.Unmarshal([]byte(outS), &summary); err != nil || !summary.OK {
		t.Fatalf("browser script summary: ok=%v err=%v\n%s", summary.OK, err, outS)
	}
	t.Logf("browser script ok in %v: %d pages, %d responses (%d bodies), %d CSP violations, %d forbidden strings",
		elapsed.Round(time.Millisecond), summary.PagesChecked, summary.Responses, summary.ResponseBodiesChecked,
		summary.CSPViolations, len(strs))
	if summary.PagesChecked < 4 {
		t.Errorf("only %d pages were checked", summary.PagesChecked)
	}
	if testing.Verbose() {
		t.Logf("script summary:\n%s", outS)
	}

	// --- the real log was not written by any of it ------------------------------------------
	env.same("after the browser session")
	checkOutputs(t, f, forbidden{specs: seed.Specs}, false)
	if lines := grepLines(f.Logs(), "withheld"); lines != "" {
		t.Errorf("serve logs contain a \"withheld\" line:\n%s", lines)
	}
}
