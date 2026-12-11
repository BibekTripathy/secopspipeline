package e2e

// Anonymous pushes into a demo repo, on the real binary: the visitor needs no
// token, may only push try/<name>, is recorded as demo-visitor:<hash>, and
// their address is nowhere on disk or in the logs.

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	visitorIP  = "203.0.113.77"
	demoRepoNm = "demo/playground"
)

const demoProxyConfig = "server:\n  trusted_proxies: [127.0.0.1/32]\n  client_ip_header: CF-Connecting-IP\n"

var visitorActor = regexp.MustCompile(`^demo-visitor:[0-9a-f]{16}$`)

// anonWork is a work tree with one clean commit.
func anonWork(t *testing.T, f *ServeFixture, files map[string]string) string {
	t.Helper()
	work := filepath.Join(f.Dir, "anon-work")
	run(t, f.Dir, "git", "init", "--quiet", "--initial-branch=main", work)
	run(t, work, "git", "config", "user.email", "visitor@example.com")
	run(t, work, "git", "config", "user.name", "Visitor")
	run(t, work, "git", "config", "commit.gpgsign", "false")
	for name, content := range files {
		writeFile(t, filepath.Join(work, name), content)
	}
	run(t, work, "git", "add", "-A")
	run(t, work, "git", "commit", "--quiet", "-m", "demo commit")
	return work
}

// anonPush pushes HEAD to dst with no credentials, claiming to be visitorIP
// through the trusted proxy header, and returns git's combined output.
func anonPush(f *ServeFixture, work, dst string) (string, error) {
	cmd := exec.Command("git", "-c", "http.extraHeader=CF-Connecting-IP: "+visitorIP,
		"push", fmt.Sprintf("http://%s/%s.git", f.GitAddr, demoRepoNm), "HEAD:"+dst)
	cmd.Dir = work
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

type auditRow struct {
	Verdict string `json:"verdict"`
	Actor   string `json:"actor"`
	Ref     string `json:"ref"`
}

func auditRows(t *testing.T, f *ServeFixture) []auditRow {
	t.Helper()
	b, err := os.ReadFile(f.AuditPath())
	if err != nil {
		t.Fatal(err)
	}
	var rows []auditRow
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var r auditRow
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("audit line: %v", err)
		}
		rows = append(rows, r)
	}
	return rows
}

// assertNoRawIP fails if ip appears in any file under the data dir (the
// database and its journal, the audit log, reports, quarantine and upstream
// repositories) or in the serve process's captured output.
func assertNoRawIP(t *testing.T, f *ServeFixture, ip string) {
	t.Helper()
	files := 0
	err := filepath.WalkDir(f.DataDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil // sockets, vanished temp files
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		files++
		if strings.Contains(string(b), ip) {
			t.Errorf("the visitor address %s is in %s", ip, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 3 {
		t.Errorf("only %d files scanned under %s; the walk is not looking at the data dir", files, f.DataDir)
	}
	if strings.Contains(f.Logs(), ip) {
		t.Errorf("the visitor address %s is in serve's output:\n%s", ip, f.Logs())
	}
}

func TestDemoAnonymousPushReleasedAndPrivate(t *testing.T) {
	f := newDemoServeFixtureWith(t, demoServeOptions{TopExtra: demoProxyConfig})
	work := anonWork(t, f, map[string]string{"hello.txt": "hello, demo\n"})
	head := strings.TrimSpace(run(t, work, "git", "rev-parse", "HEAD"))

	out, err := anonPush(f, work, "refs/heads/try/x")
	if err != nil {
		t.Fatalf("anonymous push of a clean commit to try/x failed: %v\n%s\n%s", err, out, f.Logs())
	}
	f.WaitUpstreamRev(t, "refs/heads/try/x", head, 15e9)

	// main is refused with the reason in git's own output, and nothing lands.
	out, err = anonPush(f, work, "refs/heads/main")
	if err == nil {
		t.Fatalf("anonymous push to main succeeded:\n%s", out)
	}
	if !strings.Contains(out, "demo: only branches named try/<name> can be pushed here (got refs/heads/main)") {
		t.Errorf("git's output does not carry the try/* message:\n%s", out)
	}
	if f.UpstreamRev("refs/heads/main") != "" {
		t.Error("main reached the upstream")
	}

	// The audit chain: release + forwarded for try/x, nothing for the refusal,
	// and the actor is the hashed visitor.
	rows := auditRows(t, f)
	var releases int
	for _, r := range rows {
		if r.Verdict == "release" {
			releases++
			if !visitorActor.MatchString(r.Actor) {
				t.Errorf("release actor = %q, want demo-visitor:<16 hex>", r.Actor)
			}
		}
		if strings.Contains(r.Ref, "main") {
			t.Errorf("the refused push left an audit entry: %+v", r)
		}
	}
	if releases != 1 {
		t.Errorf("audit rows = %+v, want exactly one release", rows)
	}
	f.cli(t, "audit", "-verify")

	// A wrong token to a demo repo is still a 401: credentials are never
	// silently downgraded to anonymous.
	req, _ := http.NewRequest("GET", fmt.Sprintf("http://%s/%s.git/info/refs?service=git-receive-pack", f.GitAddr, demoRepoNm), nil)
	req.SetBasicAuth("x", "sqg_wrong")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("bad token to a demo repo = %d, want 401", resp.StatusCode)
	}

	// The line is written by the serve process and copied into f.Logs()
	// asynchronously, so it may arrive just after the 401.
	logDeadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(f.Logs(), "client_ip=demo-visitor:") {
		if time.Now().After(logDeadline) {
			t.Errorf("serve's logs do not carry the hashed visitor:\n%s", f.Logs())
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	assertNoRawIP(t, f, visitorIP)
}

func TestDemoAnonymousHoldRecordsTheReservedUser(t *testing.T) {
	f := newDemoServeFixtureWith(t, demoServeOptions{TopExtra: demoProxyConfig, HoldPolicy: true})
	work := anonWork(t, f, map[string]string{"cfg.txt": "key = AKIAIOSFODNN7EXAMPLE\n"})

	out, err := anonPush(f, work, "refs/heads/try/held")
	if err == nil {
		t.Fatalf("a push with a secret was not held:\n%s", out)
	}
	if f.UpstreamRev("refs/heads/try/held") != "" {
		t.Error("the held push reached the upstream")
	}

	s := f.Login(t)
	r := s.Send(t, Request{Method: "GET", Path: "/api/holds"})
	if r.Status != http.StatusOK {
		t.Fatalf("GET /api/holds = %d\n%s", r.Status, f.Logs())
	}
	body := string(r.Body)
	if !strings.Contains(body, "try/held") || !strings.Contains(body, "demo-visitor") {
		t.Errorf("the hold is not listed with its visitor actor: %s", body)
	}
	assertNoRawIP(t, f, visitorIP)
}

// Without demo mode an anonymous push is just a 401, as always.
func TestNormalModeAnonymousPushIs401(t *testing.T) {
	f := newServeFixture(t)
	url := fmt.Sprintf("http://%s/%s.git/info/refs?service=git-receive-pack", f.GitAddr, ServeRepoName)
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") == "" {
		t.Errorf("anonymous info/refs = %d (%q), want 401 with a challenge", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}

	work := filepath.Join(f.Dir, "anon")
	run(t, f.Dir, "git", "init", "--quiet", "--initial-branch=main", work)
	run(t, work, "git", "config", "user.email", "v@example.com")
	run(t, work, "git", "config", "user.name", "V")
	run(t, work, "git", "config", "commit.gpgsign", "false")
	writeFile(t, filepath.Join(work, "a.txt"), "x\n")
	run(t, work, "git", "add", "-A")
	run(t, work, "git", "commit", "--quiet", "-m", "c")
	cmd := exec.Command("git", "push", fmt.Sprintf("http://%s/%s.git", f.GitAddr, ServeRepoName), "HEAD:refs/heads/try/x")
	cmd.Dir = work
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Errorf("anonymous push to a normal gateway succeeded:\n%s", out)
	}
	if f.UpstreamRev("refs/heads/try/x") != "" {
		t.Error("an anonymous push reached the upstream of a normal gateway")
	}
}
