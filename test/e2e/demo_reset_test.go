package e2e

// `gateway demo reset` run as a separate process while `gateway serve` is
// running in demo mode: the audit chain restarts with a single demo-reset
// entry that verifies, and the running server notices within seconds and ends
// its admin sessions.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const demoServeConfigTmpl = `listen: %[1]s
admin_listen: %[2]s
data_dir: %[3]s
dashboard:
  enabled: true
demo:
  enabled: true
  public_url: %[6]s
%[7]supstream:
  forward_retry_interval: 1s
repos:
  demo/playground:
    url: %[4]s
    demo: true
log:
  level: debug
  format: text
%[5]s`

// demoServeOptions are the knobs of newDemoServeFixtureWith.
type demoServeOptions struct {
	// TopExtra is YAML appended as top-level keys, ending in a newline.
	TopExtra string
	// HoldPolicy writes a policy under which every secrets finding is held,
	// and points policy_file at it.
	HoldPolicy bool
	// ShippedPolicy points policy_file at a copy of deploy/demo/policy.yaml,
	// the policy the public demo runs. It wins over HoldPolicy.
	ShippedPolicy bool
	// DemoExtra is YAML under the demo: key, every line indented by two
	// spaces and ending in a newline (for example a "  caps:" block).
	DemoExtra string
	// TLSProxy puts an HTTPS reverse proxy in front of the public listener
	// and sets demo.public_url to its origin, the way production sits behind
	// Cloudflare: the public POST handlers need an https Origin and the CSRF
	// cookie is Secure. The proxy is f.Proxy. It makes serve trust the proxy
	// (127.0.0.1/32) and read the visitor address from CF-Connecting-IP,
	// which the proxy sets; see tlsProxy.
	TLSProxy bool
}

// newDemoServeFixture is newServeFixture for demo mode: the one repo is a demo
// repo whose upstream lives under data_dir, as the demo rails require.
func newDemoServeFixture(t *testing.T) *ServeFixture {
	t.Helper()
	return newDemoServeFixtureWith(t, demoServeOptions{})
}

func newDemoServeFixtureWith(t *testing.T, opts demoServeOptions) *ServeFixture {
	t.Helper()
	requireGit(t)
	dir := t.TempDir()
	f := &ServeFixture{
		t:            t,
		Dir:          dir,
		DataDir:      filepath.Join(dir, "data"),
		UpstreamPath: filepath.Join(dir, "data", "upstream", "playground.git"),
		ConfigPath:   filepath.Join(dir, "gateway.yaml"),
		Binary:       buildGatewayBinary(t),
		GitAddr:      freeAddr(t),
		AdminAddr:    freeAddr(t),
		logs:         &syncBuffer{},
	}
	f.BaseURL = "http://" + f.AdminAddr
	extra := opts.TopExtra
	publicURL := "https://demo.example.com"
	if opts.TLSProxy {
		f.Proxy = newTLSProxy(t, f.GitAddr)
		publicURL = f.Proxy.URL
		extra += demoProxyConfig
	}
	switch {
	case opts.ShippedPolicy:
		policyPath := filepath.Join(dir, "policy.yaml")
		writeFile(t, policyPath, readFile(t, filepath.Join("..", "..", "deploy", "demo", "policy.yaml")))
		extra += "policy_file: " + policyPath + "\n"
	case opts.HoldPolicy:
		policyPath := filepath.Join(dir, "policy.yaml")
		writeFile(t, policyPath, serveHoldPolicy)
		extra += "policy_file: " + policyPath + "\n"
	}
	writeFile(t, f.ConfigPath, fmt.Sprintf(demoServeConfigTmpl, f.GitAddr, f.AdminAddr, f.DataDir, f.UpstreamPath, extra, publicURL, opts.DemoExtra))
	f.cli(t, "user", "-create", "alice")
	f.cli(t, "user", "-create", "bob")
	f.PushToken = f.issueToken(t, "alice", "push")
	f.ReviewToken = f.issueToken(t, "bob", "review")
	f.start(t)
	return f
}

func (f *ServeFixture) auditVerdicts(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(f.AuditPath())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		var e struct {
			Verdict string `json:"verdict"`
		}
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("audit line: %v", err)
		}
		out = append(out, e.Verdict)
	}
	return out
}

func TestDemoResetFromAnotherProcessEndsSessions(t *testing.T) {
	f := newDemoServeFixture(t)

	// First run: serve initialised the demo, so the chain starts with a
	// demo-reset entry.
	if got := f.auditVerdicts(t); strings.Join(got, ",") != "demo-reset" {
		t.Fatalf("audit after the first start = %v, want [demo-reset]\n%s", got, f.Logs())
	}

	// A push through the gateway, so there is something to wipe.
	work := filepath.Join(f.Dir, "work")
	writeFile(t, filepath.Join(work, "a.txt"), "hello\n")
	run(t, work, "git", "init", "--quiet", "--initial-branch=try/one")
	run(t, work, "git", "config", "user.email", "a@example.com")
	run(t, work, "git", "config", "user.name", "A")
	run(t, work, "git", "config", "commit.gpgsign", "false")
	run(t, work, "git", "add", "-A")
	run(t, work, "git", "commit", "--quiet", "-m", "first")
	cmd := exec.Command("git", "push", fmt.Sprintf("http://token:%s@%s/demo/playground.git", f.PushToken, f.GitAddr), "HEAD:refs/heads/try/one")
	cmd.Dir = work
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	if got := f.auditVerdicts(t); strings.Join(got, ",") != "demo-reset,release,forwarded" {
		t.Fatalf("audit after a push = %v", got)
	}
	if f.UpstreamRev("refs/heads/try/one") == "" {
		t.Fatal("the push did not reach the upstream")
	}

	old := f.Login(t)
	if r := old.Send(t, Request{Method: "GET", Path: "/api/overview"}); r.Status != http.StatusOK {
		t.Fatalf("overview before the reset = %d", r.Status)
	}

	// The reset is a separate process: the CLI.
	out := f.cli(t, "demo", "reset")
	if !strings.Contains(out, "demo reset complete") {
		t.Fatalf("unexpected reset output:\n%s", out)
	}

	if got := f.auditVerdicts(t); strings.Join(got, ",") != "demo-reset" {
		t.Errorf("audit after the reset = %v, want exactly [demo-reset]", got)
	}
	f.cli(t, "audit", "-verify")
	if f.UpstreamRev("refs/heads/try/one") != "" {
		t.Error("the upstream still has the pushed ref after the reset")
	}

	// The running server notices within a few seconds and ends the session.
	deadline := time.Now().Add(5 * time.Second)
	for {
		r := old.Send(t, Request{Method: "GET", Path: "/api/overview"})
		if r.Status == http.StatusUnauthorized {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the old admin session still works %v after the reset (status %d)\n%s", 5*time.Second, r.Status, f.Logs())
		}
		time.Sleep(100 * time.Millisecond)
	}
	// The line is written by the serve process and copied into f.Logs()
	// asynchronously, so it may arrive just after the 401.
	logDeadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(f.Logs(), "demo reset observed") {
		if time.Now().After(logDeadline) {
			t.Errorf("serve never logged that it observed the reset:\n%s", f.Logs())
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// A fresh login sees an intact, empty overview built from the new chain.
	body, o := getOverview(t, f.Login(t))
	if !o.AuditIntact || o.Windows.All != (ovCounts{}) {
		t.Errorf("overview after the reset = %s, want intact and empty", bytes.TrimSpace(body))
	}
}
