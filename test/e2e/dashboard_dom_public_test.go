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

import (
	"bytes"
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
	})

	// --- run the browser script ------------------------------------------------------------
	ctx, cancel := context.WithTimeout(context.Background(), domScriptTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", filepath.Join("web", "scripts", "dom-public-demo.mjs"))
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		"PUBLIC_URL="+f.Proxy.URL,
		"SECRETS_FILE="+secretsFile,
		"EXPECT_FILE="+expectFile,
	)
	var stdout, stderr bytes.Buffer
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
		t.Fatalf("browser script failed: %v\nstderr:\n%s", runErr, errOut)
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
	if testing.Verbose() {
		t.Logf("script summary:\n%s", outS)
	}

	// --- the server side of the same session -------------------------------------------------
	checkOutputs(t, f, fb, false)
	if lines := grepLines(f.Logs(), "withheld"); lines != "" {
		t.Errorf("serve logs contain a \"withheld\" line:\n%s", lines)
	}
	f.WaitUpstreamRev(t, "refs/heads/try/subj", strings.TrimSpace(run(t, filepath.Join(f.Dir, "w-p5"), "git", "rev-parse", "HEAD")), 15*time.Second)
	for _, ref := range []string{"try/gh", "try/blocked", "try/pw"} {
		if got := f.UpstreamRev("refs/heads/" + ref); got != "" {
			t.Errorf("%s reached the upstream: %s", ref, got)
		}
	}
	f.cli(t, "audit", "-verify")
}
