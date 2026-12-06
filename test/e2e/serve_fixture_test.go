package e2e

// ServeFixture runs the REAL `gateway serve` binary as a subprocess, with the
// real wiring of cmd/gateway/serve.go: git listener, admin listener and the
// reviewer dashboard mounted on it. The in-process harness in harness_test.go
// has no admin listener, so it cannot exercise any of that.
//
// Reuse it from any test in this package:
//
//	f := newServeFixture(t)             // builds nothing new: uses buildGatewayBinary
//	wt := f.NewWorkTree(t)              // a clone whose "gateway" remote carries f.PushToken
//	wt.Commit("msg", map[string]string{"a.txt": "x"})
//	out, err := wt.Push("main")         // goes through the gateway; a hold makes err != nil
//	s := f.Login(t)                     // browser-like session on f.BaseURL
//	r := s.Send(t, Request{Method: "GET", Path: "/api/holds"})
//
// What the fixture sets up, all on 127.0.0.1 with free ports:
//
//   - config file (YAML, written to a temp dir) with listen, admin_listen,
//     dashboard.enabled: true (loopback, so it is mounted), debug logging and
//     one repo, ServeRepoName, mapped to a local bare upstream repo;
//   - a policy under which every finding of the secrets scanner is HELD
//     (rule "hold-secrets": scanner secrets, no min_severity, action hold).
//     The shipped default and example policies BLOCK secrets, so a hold needs
//     this explicit policy. No product default is changed;
//   - users alice (push token) and bob (review token), created with the real
//     CLI: `gateway user -create` and `gateway token -user -issue -scopes`,
//     against the same config; the printed token is parsed from stdout.
//
// Exposed for later subtasks (Playwright DOM test, approve-over-HTTP): BaseURL,
// GitAddr, ReviewToken, PushToken, Planted (see Plant), Logs, AuditPath,
// UpstreamRev, WaitUpstreamRev, Login.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
)

// ServeRepoName is the repository the fixture's gateway fronts.
const ServeRepoName = "acme/api"

// ServeFixture is a running `gateway serve` process and everything around it.
type ServeFixture struct {
	t *testing.T

	// BaseURL is the admin listener, e.g. http://127.0.0.1:41233. The
	// dashboard is at BaseURL+"/dashboard/", its API under BaseURL+"/api/".
	BaseURL string
	// AdminAddr and GitAddr are host:port of the two listeners.
	AdminAddr, GitAddr string
	// PushToken has the push scope (user alice); ReviewToken the review scope
	// (user bob). Both are raw secrets: they must never appear in any output.
	PushToken, ReviewToken string
	// Proxy is the HTTPS front of the public listener, set only by a demo
	// fixture started with TLSProxy.
	Proxy *tlsProxy
	// Planted lists every raw secret a test put into a commit; see Plant.
	Planted []string

	Dir          string // temp dir holding everything below
	ConfigPath   string
	DataDir      string
	UpstreamPath string // bare "real remote" the gateway forwards to
	Binary       string

	logs *syncBuffer

	// The running serve process, and a channel that receives its exit status.
	// nil between stop and the next start; see Restart.
	proc    *exec.Cmd
	exited  chan error
	cleanup bool // the one t.Cleanup that stops proc is registered
}

// syncBuffer is a goroutine-safe bytes.Buffer; the subprocess writes to it
// while the test reads.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

const serveHoldPolicy = `version: 1
default: release
fail_closed: true
rules:
  - name: hold-secrets
    scanner: secrets
    action: hold
`

const serveConfigTmpl = `listen: %[1]s
admin_listen: %[2]s
data_dir: %[3]s
policy_file: %[4]s
dashboard:
  enabled: true
scan:
  workers: 4
  timeout: 1m
%[7]supstream:
  forward_retry_interval: 1s
repos:
  %[5]s:
    url: %[6]s
log:
  level: debug
  format: text
%[8]s`

var tokenLine = regexp.MustCompile(`(?m)^\s+(sqg_[A-Za-z0-9_-]+)\s*$`)

// newServeFixture builds nothing itself (buildGatewayBinary compiles once per
// test run), writes the config, creates the users and tokens through the CLI,
// starts `gateway serve` and waits for the admin health endpoint.
func newServeFixture(t *testing.T) *ServeFixture {
	t.Helper()
	return newServeFixtureWithPolicy(t, serveHoldPolicy)
}

// newServeFixtureWithPolicy is newServeFixture with an explicit policy file
// body; "" uses no policy file, i.e. the gateway's built-in default policy.
func newServeFixtureWithPolicy(t *testing.T, policyYAML string) *ServeFixture {
	t.Helper()
	return newServeFixtureWithOptions(t, serveOptions{Policy: policyYAML})
}

// serveOptions are the knobs of newServeFixtureWithOptions. The zero value is
// "built-in default policy, nothing extra in the config".
type serveOptions struct {
	// Policy is the policy file body; "" uses no policy file.
	Policy string
	// ScanExtra is YAML placed under the config's scan: key, every line
	// indented by two spaces and ending in a newline (for example a
	// "  verify:" block).
	ScanExtra string
	// TopExtra is YAML appended at the end of the config as top-level keys
	// (for example "server:\n  trusted_proxies: [...]\n"), ending in a newline.
	TopExtra string
}

// newServeFixtureWithOptions is the general constructor behind
// newServeFixture and newServeFixtureWithPolicy.
func newServeFixtureWithOptions(t *testing.T, opts serveOptions) *ServeFixture {
	t.Helper()
	policyYAML := opts.Policy
	requireGit(t)

	dir := t.TempDir()
	f := &ServeFixture{
		t:            t,
		Dir:          dir,
		DataDir:      filepath.Join(dir, "data"),
		UpstreamPath: filepath.Join(dir, "upstream.git"),
		ConfigPath:   filepath.Join(dir, "gateway.yaml"),
		Binary:       buildGatewayBinary(t),
		GitAddr:      freeAddr(t),
		AdminAddr:    freeAddr(t),
		logs:         &syncBuffer{},
	}
	f.BaseURL = "http://" + f.AdminAddr

	run(t, dir, "git", "init", "--bare", "--quiet", "--initial-branch=main", f.UpstreamPath)

	policyPath := ""
	if policyYAML != "" {
		policyPath = filepath.Join(dir, "policy.yaml")
		writeFile(t, policyPath, policyYAML)
	}
	writeFile(t, f.ConfigPath, fmt.Sprintf(serveConfigTmpl,
		f.GitAddr, f.AdminAddr, f.DataDir, policyPath, ServeRepoName, f.UpstreamPath, opts.ScanExtra, opts.TopExtra))

	// Users and tokens through the real CLI, same config as serve.
	f.cli(t, "user", "-create", "alice")
	f.cli(t, "user", "-create", "bob")
	f.PushToken = f.issueToken(t, "alice", "push")
	f.ReviewToken = f.issueToken(t, "bob", "review")

	f.start(t)
	return f
}

// cli runs `gateway <args> -config <cfg>` and returns stdout. Stderr is kept
// out of it (the token command prints a warning there).
func (f *ServeFixture) cli(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command(f.Binary, append(args, "-config", f.ConfigPath)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("gateway %s: %v\n%s", args[0], err, stderr.String())
	}
	return stdout.String()
}

func (f *ServeFixture) issueToken(t *testing.T, user, scope string) string {
	t.Helper()
	out := f.cli(t, "token", "-user", user, "-issue", user+"-"+scope, "-scopes", scope)
	m := tokenLine.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no token in `gateway token -issue` output (not shown: it may hold a secret)")
	}
	return m[1]
}

func (f *ServeFixture) start(t *testing.T) {
	t.Helper()
	cmd := exec.Command(f.Binary, "serve", "-config", f.ConfigPath)
	cmd.Stdout, cmd.Stderr = f.logs, f.logs
	// Git hooks the server spawns inherit the pipe; do not wait on them forever.
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		t.Fatalf("start gateway serve: %v", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	f.proc, f.exited = cmd, exited
	if !f.cleanup {
		f.cleanup = true
		t.Cleanup(func() { f.stop(t) })
	}

	waitReachable(t, f.GitAddr)
	deadline := time.Now().Add(15 * time.Second)
	for {
		resp, err := http.Get(f.BaseURL + "/healthz")
		if err == nil {
			ok := resp.StatusCode == http.StatusOK
			resp.Body.Close()
			if ok {
				return
			}
		}
		select {
		case err := <-exited:
			f.proc, f.exited = nil, nil // already reaped
			t.Fatalf("gateway serve exited during startup: %v\n%s", err, f.Logs())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("admin /healthz never became ready\n%s", f.Logs())
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// stop kills the serve process (no graceful shutdown, as after a crash) and
// waits for it to exit. It does nothing when no process is running.
func (f *ServeFixture) stop(t *testing.T) {
	t.Helper()
	if f.proc == nil {
		return
	}
	_ = f.proc.Process.Kill()
	select {
	case <-f.exited:
	case <-time.After(15 * time.Second):
		t.Errorf("gateway serve did not exit after kill")
	}
	f.proc, f.exited = nil, nil
}

// Restart stops `gateway serve` and starts it again on the same config, data
// directory and ports, and waits until it is reachable. Sessions of the old
// process are gone: log in again.
func (f *ServeFixture) Restart(t *testing.T) {
	t.Helper()
	f.stop(t)
	f.start(t)
}

// Logs returns everything the serve process wrote to stdout and stderr so far.
func (f *ServeFixture) Logs() string { return f.logs.String() }

// AuditPath is the serve process's audit log file.
func (f *ServeFixture) AuditPath() string {
	cfg := config.Default()
	cfg.DataDir = f.DataDir
	return cfg.AuditLogPath()
}

// Plant records raw secrets a test put into commits, so later checks (and
// other subtasks) know what must never be displayed.
func (f *ServeFixture) Plant(raw ...string) { f.Planted = append(f.Planted, raw...) }

// UpstreamRev resolves a ref in the real remote, or "" if it does not exist.
func (f *ServeFixture) UpstreamRev(ref string) string {
	out, err := exec.Command("git", "-C", f.UpstreamPath, "rev-parse", "--verify", "--quiet", ref).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// WaitUpstreamRev waits until the real remote's ref equals want.
func (f *ServeFixture) WaitUpstreamRev(t *testing.T, ref, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for f.UpstreamRev(ref) != want {
		if time.Now().After(deadline) {
			t.Fatalf("upstream %s = %q after %v, want %q", ref, f.UpstreamRev(ref), timeout, want)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// ---- developer work tree ------------------------------------------------

// WorkTree is a developer clone whose "gateway" remote pushes through the
// gateway with the push token.
type WorkTree struct {
	f   *ServeFixture
	Dir string
}

// NewWorkTree creates an empty repo on branch main with remote "gateway".
func (f *ServeFixture) NewWorkTree(t *testing.T) *WorkTree {
	t.Helper()
	w := &WorkTree{f: f, Dir: filepath.Join(f.Dir, "work")}
	if err := os.MkdirAll(w.Dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	run(t, w.Dir, "git", "init", "--quiet", "--initial-branch=main")
	run(t, w.Dir, "git", "config", "user.email", "alice@example.com")
	run(t, w.Dir, "git", "config", "user.name", "Alice")
	run(t, w.Dir, "git", "config", "commit.gpgsign", "false")
	run(t, w.Dir, "git", "remote", "add", "gateway",
		fmt.Sprintf("http://token:%s@%s/%s.git", f.PushToken, f.GitAddr, ServeRepoName))
	return w
}

// Git runs a git command in the work tree and fails the test on error.
func (w *WorkTree) Git(t *testing.T, args ...string) string {
	t.Helper()
	return run(t, w.Dir, "git", args...)
}

// Commit writes files (path -> content) and commits them with message
// (subject, blank line, body), as the configured author.
func (w *WorkTree) Commit(t *testing.T, message string, files map[string]string) string {
	t.Helper()
	return w.CommitAs(t, "", message, files)
}

// CommitAs is Commit with an explicit author name ("" keeps the default).
func (w *WorkTree) CommitAs(t *testing.T, author, message string, files map[string]string) string {
	t.Helper()
	for name, content := range files {
		writeFile(t, filepath.Join(w.Dir, name), content)
	}
	w.Git(t, "add", "-A")
	msgFile := filepath.Join(w.f.Dir, "commitmsg")
	writeFile(t, msgFile, message+"\n")
	cmd := exec.Command("git", "commit", "--quiet", "--allow-empty", "-F", msgFile)
	cmd.Dir = w.Dir
	cmd.Env = os.Environ()
	if author != "" {
		cmd.Env = append(cmd.Env, "GIT_AUTHOR_NAME="+author)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v\n%s", err, out)
	}
	return strings.TrimSpace(w.Git(t, "rev-parse", "HEAD"))
}

// Push runs `git push gateway <args>` and returns its combined output. A held
// or blocked push makes the error non-nil.
func (w *WorkTree) Push(args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"push", "gateway"}, args...)...)
	cmd.Dir = w.Dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// ---- browser-like HTTP session -------------------------------------------

// Request describes one HTTP call to the admin listener. For POST/PUT/PATCH/
// DELETE the same-origin Origin header and X-CSRF-Token are added, as the
// browser SPA does, unless suppressed.
type Request struct {
	Method, Path string
	JSON         any    // marshalled as the body, Content-Type application/json
	Body         []byte // raw body (used when JSON is nil)
	ContentType  string // overrides the default
	Header       map[string]string
	NoCSRF       bool // omit X-CSRF-Token
	NoCookies    bool // send without the session cookie jar
}

// Response is a fully captured HTTP response.
type Response struct {
	Status int
	Proto  string
	Reason string // e.g. "404 Not Found"
	Header http.Header
	Body   []byte
}

// Dump renders status line, headers and body as one string (what a wire
// capture would hold), for scanning.
func (r *Response) Dump() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\r\n", r.Proto, r.Reason)
	_ = r.Header.Write(&b)
	b.WriteString("\r\n")
	b.Write(r.Body)
	return b.String()
}

// Session is an HTTP client for the dashboard: a cookie jar and, once logged
// in, the CSRF token. Redirects are not followed, so they are observable.
type Session struct {
	f      *ServeFixture
	Client *http.Client
	plain  *http.Client
	CSRF   string
	User   string
}

func newClient(jar http.CookieJar) *http.Client {
	return &http.Client{
		Jar:     jar,
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// NewSession returns an unauthenticated session (empty cookie jar).
func (f *ServeFixture) NewSession(t *testing.T) *Session {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	return &Session{f: f, Client: newClient(jar), plain: newClient(nil)}
}

// Login does what the browser does: POST /api/session with the review PAT,
// same-origin Origin and a JSON body. The cookie lands in the jar and the
// CSRF token is kept for later state-changing requests.
func (f *ServeFixture) Login(t *testing.T) *Session {
	t.Helper()
	s := f.NewSession(t)
	r := s.Send(t, Request{Method: "POST", Path: "/api/session", JSON: map[string]string{"token": f.ReviewToken}})
	if r.Status != http.StatusOK {
		t.Fatalf("login: status %d: %s", r.Status, r.Body)
	}
	var v struct {
		User string `json:"user"`
		CSRF string `json:"csrf_token"`
	}
	if err := json.Unmarshal(r.Body, &v); err != nil || v.CSRF == "" {
		t.Fatalf("login: bad body (%v)", err)
	}
	s.CSRF, s.User = v.CSRF, v.User
	return s
}

// Send performs one request and captures the whole response.
func (s *Session) Send(t *testing.T, rq Request) *Response {
	t.Helper()
	var body io.Reader
	ct := rq.ContentType
	switch {
	case rq.JSON != nil:
		b, err := json.Marshal(rq.JSON)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		body = bytes.NewReader(b)
		if ct == "" {
			ct = "application/json"
		}
	case rq.Body != nil:
		body = bytes.NewReader(rq.Body)
	}
	req, err := http.NewRequestWithContext(context.Background(), rq.Method, s.f.BaseURL+rq.Path, body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	switch rq.Method {
	case "POST", "PUT", "PATCH", "DELETE":
		req.Header.Set("Origin", s.f.BaseURL)
		if !rq.NoCSRF && s.CSRF != "" {
			req.Header.Set("X-CSRF-Token", s.CSRF)
		}
	}
	for k, v := range rq.Header {
		req.Header.Set(k, v)
	}
	c := s.Client
	if rq.NoCookies {
		c = s.plain
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", rq.Method, rq.Path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s: %v", rq.Method, rq.Path, err)
	}
	return &Response{Status: resp.StatusCode, Proto: resp.Proto, Reason: resp.Status, Header: resp.Header, Body: b}
}
