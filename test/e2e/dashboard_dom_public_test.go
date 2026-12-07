package e2e

// TestDashboardDOMRedactionPublicDemo is the browser half of the public demo:
// the real server-rendered pages (/, /demo/holds, /demo/holds/{id},
// /demo/upstream) in headless Chromium (web/scripts/dom-public-demo.mjs),
// against the real `gateway serve` binary in demo mode with the shipped demo
// policy, behind a TLS proxy (see demo_public_e2e_test.go). Its name starts
// with TestDashboardDOMRedaction so that CI's and `make dom-test`'s -run
// pattern runs it with the dashboard test, under the same prerequisite rules
// (DASHBOARD_DOM_TEST=1 turns a missing prerequisite into a failure,
// PW_CHROMIUM_PATH names a Chromium binary).
//
// Anonymous pushes of planted corpus secrets put holds on the public pages:
// secrets in files, one in a commit SUBJECT and one in a commit BODY, each on
// its own try/<x> branch from its own visitor address. One more push, of an
// AWS secret access key, is BLOCKED by the demo policy; its branch must be
// shown nowhere. The script then visits every page, refuses a note holding a
// secret, approves one hold (whose commit subject carries a secret) and
// rejects another, and checks the result on /demo/upstream.
//
// The live feed on the landing page is tested last, with the page kept open
// while this test acts for the script (the two exchange marker files in a
// shared directory: the script writes ready-<step>, this test does the step and
// writes <step>-done): a held push (a corpus secret) and a clean push, then ten
// more clean pushes so the feed passes its cap of 20 items, then `gateway demo
// reset` from another process, then one more push. The script checks the feed
// list after each (see dom-public-demo.mjs).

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

func TestDashboardDOMRedactionPublicDemo(t *testing.T) {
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

	f := newDemoServeFixtureWith(t, demoServeOptions{ShippedPolicy: true, TLSProxy: true})
	v := f.Proxy.newVisitor(t)

	// --- the planted secrets -------------------------------------------------------
	cAWS := corpusCase(t, "aws-key-in-dotenv")
	cGH := corpusCase(t, "github-token-ghp")
	cSlack := corpusCase(t, "slack-bot-token")
	cPW := corpusCase(t, "password-assignment")
	cJWT := corpusCase(t, "jwt-in-source")
	cBlocked := corpusCase(t, "aws-secret-in-dotenv") // the demo policy BLOCKS this rule
	subj := corpusSpec(t, "stripe-live-key")          // in a commit SUBJECT
	body := corpusSpec(t, "google-api-key-in-html")   // in a commit BODY
	note := corpusSpec(t, "stripe-restricted-key")    // typed into an approve note
	held := []secretSpec{newSecretSpec(t, cAWS), newSecretSpec(t, cGH), newSecretSpec(t, cSlack),
		newSecretSpec(t, cPW), newSecretSpec(t, cJWT), subj, body}
	blocked := newSecretSpec(t, cBlocked)
	specs := append(append([]secretSpec{}, held...), blocked, note)
	for _, s := range specs {
		f.Plant(s.Raw)
	}
	fb := forbidden{specs: specs}

	// --- anonymous pushes, each to its own branch and from its own address -------------
	type push struct {
		branch  string
		message string
		files   map[string]string
	}
	pushes := []push{
		{"try/awsid", "add environment config", map[string]string{cAWS.Path: cAWS.Content}},
		{"try/gh", "add release script", map[string]string{cGH.Path: cGH.Content}},
		{"try/slack", "wire up slack bot", map[string]string{cSlack.Path: cSlack.Content}},
		{"try/pw", "tune database settings", map[string]string{cPW.Path: cPW.Content}},
		{"try/jwt", "add session helper", map[string]string{cJWT.Path: cJWT.Content}},
		{"try/subj", "rotate billing key " + subj.Raw, map[string]string{"docs/billing.txt": "billing key rotated\n"}},
		{"try/body", "document deploy steps\n\nTemporary key for testing: " + body.Raw, map[string]string{"docs/deploy.txt": "deploy notes\n"}},
	}
	idOf := map[string]string{}
	for i, p := range pushes {
		before := holdIDs(v.get200("/demo/holds"))
		work := demoWork(t, f, "p"+strconv.Itoa(i), "Pat Visitor", "pat@example.com", p.message, p.files)
		pv := f.Proxy.newVisitor(t)
		if out, err := proxyPush(f, pv, work, p.branch); err == nil {
			t.Fatalf("push to %s was not held:\n%s", p.branch, scrubForbidden(out, nil))
		}
		idOf[p.branch] = newHoldID(t, v.get200("/demo/holds"), before)
	}
	blockedWork := demoWork(t, f, "blocked", "Pat Visitor", "pat@example.com", "add production env",
		map[string]string{cBlocked.Path: cBlocked.Content})
	out, err := proxyPush(f, f.Proxy.newVisitor(t), blockedWork, "try/blocked")
	if err == nil {
		t.Fatalf("the push of an AWS secret access key was not refused:\n%s", scrubForbidden(out, nil))
	}
	if !strings.Contains(strings.ToLower(out), "block") {
		t.Fatalf("the AWS secret key push was refused, but not as blocked (the demo policy should block it):\n%s", scrubForbidden(out, nil))
	}
	if n := len(holdIDs(v.get200("/demo/holds"))); n != len(pushes) {
		t.Fatalf("want %d holds, got %d", len(pushes), n)
	}

	// --- input files for the script ------------------------------------------------------
	var strs, labels []string
	for _, s := range specs {
		strs = append(strs, s.Raw)
		labels = append(labels, s.Name+" (full secret)")
		for i, w := range s.Windows {
			strs = append(strs, w)
			labels = append(labels, s.Name+" (hidden-part window "+strconv.Itoa(i)+")")
		}
	}
	tmp := t.TempDir()
	secretsFile := filepath.Join(tmp, "secrets.json")
	writeJSON(t, secretsFile, strs)

	type holdRef struct {
		ID  string `json:"id"`
		Ref string `json:"ref"`
	}
	var holds []holdRef
	for _, p := range pushes {
		holds = append(holds, holdRef{idOf[p.branch], p.branch})
	}
	var visible []string
	for _, s := range held {
		visible = append(visible, s.Masked)
	}
	expectFile := filepath.Join(tmp, "expect.json")
	writeJSON(t, expectFile, map[string]any{
		"landing":  []string{awsExampleKeyID, awsExampleSecret},
		"holds":    holds,
		"visible":  visible,
		"absent":   []string{"try/blocked", "pat@example.com"},
		"note":     map[string]string{"secret": note.Raw, "masked": note.Masked, "rule": note.Rule},
		"noteHold": idOf["try/pw"],
		"approve":  map[string]string{"id": idOf["try/subj"], "ref": "try/subj", "subjectMasked": subj.Masked},
		"reject":   map[string]string{"id": idOf["try/gh"], "ref": "try/gh"},
		// What the feed replays when the script opens the landing page: one
		// event per push (seven held, one blocked) and per decision.
		"feed": map[string]any{
			"initial":  len(pushes) + 1 + 2,
			"classes":  map[string]int{"held": len(pushes), "blocked": 1, "approved": 1, "rejected": 1},
			"heldRule": cAWS.WantRule,
			"bulk":     feedBulk,
		},
	})
	syncDir := filepath.Join(tmp, "sync")
	if err := os.Mkdir(syncDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// --- run the browser script ------------------------------------------------------------
	timeout := domScriptTimeout + 90*time.Second // the feed steps push and reset while the page waits
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", filepath.Join("web", "scripts", "dom-public-demo.mjs"))
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		"PUBLIC_URL="+f.Proxy.URL,
		"SECRETS_FILE="+secretsFile,
		"EXPECT_FILE="+expectFile,
		"SYNC_DIR="+syncDir,
	)
	var stdout, stderr syncBuffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	// step waits for the script's ready-<name> marker (failing if the script
	// ends first), runs act, and answers with <name>-done.
	var runErr error
	scriptDone := false
	step := func(name string, act func()) {
		t.Helper()
		for {
			if _, err := os.Stat(filepath.Join(syncDir, "ready-"+name)); err == nil {
				break
			}
			select {
			case runErr = <-exited:
				scriptDone = true
				t.Fatalf("the browser script ended before step %q: %v\nstderr:\n%s", name, runErr, scrubForbidden(stderr.String(), strs))
			case <-time.After(50 * time.Millisecond):
			}
		}
		act()
		writeFile(t, filepath.Join(syncDir, name+"-done"), "")
	}
	defer func() {
		if !scriptDone {
			cancel() // a failed step must not leave the browser running
			<-exited
		}
	}()
	pushClean := func(name, branch string) {
		w := demoWork(t, f, name, "Pat Visitor", "pat@example.com", "clean push "+name, map[string]string{name + ".txt": "hello " + name + "\n"})
		if out, err := proxyPush(f, f.Proxy.newVisitor(t), w, branch); err != nil {
			t.Fatalf("clean push %s: %v\n%s", branch, err, scrubForbidden(out, nil))
		}
	}

	step("push", func() {
		held := demoWork(t, f, "live-held", "Pat Visitor", "pat@example.com", "add environment config",
			map[string]string{cAWS.Path: cAWS.Content})
		if out, err := proxyPush(f, f.Proxy.newVisitor(t), held, "try/live-held"); err == nil {
			t.Fatalf("the live push was not held:\n%s", scrubForbidden(out, nil))
		}
		pushClean("live-clean", "try/live-clean")
	})
	step("bulk", func() {
		for i := 0; i < feedBulk; i++ {
			pushClean("bulk"+strconv.Itoa(i), "try/bulk-"+strconv.Itoa(i))
		}
	})
	step("reset", func() {
		// The server-side checks of the whole session come first: the reset
		// wipes the upstream and the audit log.
		f.WaitUpstreamRev(t, "refs/heads/try/subj", strings.TrimSpace(run(t, filepath.Join(f.Dir, "w-p5"), "git", "rev-parse", "HEAD")), 15*time.Second)
		for _, ref := range []string{"try/gh", "try/blocked", "try/pw", "try/live-held"} {
			if got := f.UpstreamRev("refs/heads/" + ref); got != "" {
				t.Errorf("%s reached the upstream: %s", ref, got)
			}
		}
		f.cli(t, "audit", "-verify")
		checkOutputs(t, f, fb, false)
		if out := f.cli(t, "demo", "reset"); !strings.Contains(out, "demo reset complete") {
			t.Fatalf("unexpected reset output:\n%s", out)
		}
		for deadline := time.Now().Add(10 * time.Second); !strings.Contains(f.Logs(), "demo reset observed"); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("serve never observed the reset:\n%s", f.Logs())
			}
		}
	})
	step("post", func() { pushClean("after-reset", "try/after-reset") })

	runErr = <-exited
	scriptDone = true
	elapsed := time.Since(start)

	outS := scrubForbidden(stdout.String(), strs)
	errOut := scrubForbidden(stderr.String(), strs)
	if ctx.Err() != nil {
		t.Fatalf("browser script timed out after %v\nstderr:\n%s", timeout, errOut)
	}
	if runErr != nil {
		seen := map[int]bool{}
		for _, m := range forbiddenIndex.FindAllStringSubmatch(errOut, -1) {
			if i, _ := strconv.Atoi(m[1]); i < len(labels) && !seen[i] {
				seen[i] = true
				t.Errorf("forbidden string #%d is %s", i, labels[i])
			}
		}
		t.Fatalf("browser script failed: %v\nstderr:\n%s", runErr, errOut)
	}
	var summary struct {
		OK                    bool `json:"ok"`
		PagesChecked          int  `json:"pagesChecked"`
		Responses             int  `json:"responses"`
		ResponseBodiesChecked int  `json:"responseBodiesChecked"`
		CSPViolations         int  `json:"cspViolations"`
		EventStreams          int  `json:"eventStreams"`
		EventSourceMessages   int  `json:"eventSourceMessages"`
	}
	if err := json.Unmarshal([]byte(outS), &summary); err != nil || !summary.OK {
		t.Fatalf("browser script summary: ok=%v err=%v\n%s", summary.OK, err, outS)
	}
	t.Logf("browser script ok in %v: %d pages, %d responses (%d bodies, %d event streams, %d stream messages), %d CSP violations, %d forbidden strings",
		elapsed.Round(time.Millisecond), summary.PagesChecked, summary.Responses, summary.ResponseBodiesChecked,
		summary.EventStreams, summary.EventSourceMessages, summary.CSPViolations, len(strs))
	if summary.EventStreams < 1 || summary.EventSourceMessages < len(pushes)+1+2+feedBulk+2 {
		t.Errorf("the browser saw %d event streams and %d stream messages, too few", summary.EventStreams, summary.EventSourceMessages)
	}
	if testing.Verbose() {
		t.Logf("script summary:\n%s", outS)
	}

	// --- the server side of the same session (the checks that need the pre-reset
	// state ran in the script's "reset" step) ---------------------------------------------------
	checkOutputs(t, f, fb, false)
	if lines := grepLines(f.Logs(), "withheld"); lines != "" {
		t.Errorf("serve logs contain a \"withheld\" line:\n%s", lines)
	}
	f.cli(t, "audit", "-verify")
}

// feedBulk is how many clean pushes the feed test makes in one go. Ten on top
// of the twelve events before them put the list past its cap of 20 items.
const feedBulk = 10
