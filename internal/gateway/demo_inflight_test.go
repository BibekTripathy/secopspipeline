package gateway_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/demo"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/hook"
	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
	"github.com/BibekTripathy/SecOpsPipeline/internal/quarantine"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
	"github.com/BibekTripathy/SecOpsPipeline/internal/transport/githttp"
	"github.com/BibekTripathy/SecOpsPipeline/internal/upstream"
)

// countingGate wraps the real demo gate, counting successful Enters and how
// deeply they nested.
type countingGate struct {
	inner    *demo.Gate
	mu       sync.Mutex
	enters   int
	active   int
	maxDepth int
}

func (c *countingGate) Enter() (func(), error) {
	rel, err := c.inner.Enter()
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.enters++
	c.active++
	if c.active > c.maxDepth {
		c.maxDepth = c.active
	}
	c.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			c.active--
			c.mu.Unlock()
			rel()
		})
	}, nil
}

func (c *countingGate) stats() (enters, maxDepth int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.enters, c.maxDepth
}

type staticAuth struct{}

func (staticAuth) Authenticate(_ context.Context, secret string) (auth.Identity, error) {
	if secret != "tok" {
		return auth.Identity{}, store.ErrNotFound
	}
	return auth.Identity{User: auth.User{Username: "demo-visitor:test"}, Scopes: []auth.Scope{auth.ScopePush}}, nil
}

func run(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "commit.gpgsign=false", "-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "HOME="+dir, "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// An in-flight push (real git, real hook binary, real demo gate) holds a
// reset off until it is completely recorded, a push that starts while the
// reset is waiting is refused with the sentinel/503, and the reset then wipes
// what the push recorded.
func TestInFlightPushHoldsResetOffThenIsWiped(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the gateway binary")
	}
	root, err := os.MkdirTemp("", "dm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })

	bin := filepath.Join(root, "gateway-bin")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/BibekTripathy/SecOpsPipeline/cmd/gateway").CombinedOutput(); err != nil {
		t.Fatalf("build gateway: %v\n%s", err, out)
	}

	dataDir := filepath.Join(root, "data")
	up := filepath.Join(dataDir, "upstream", "playground.git")
	cfg := config.Default()
	cfg.DataDir = dataDir
	cfg.Demo.Enabled = true
	cfg.Demo.ResetWait = 30 * time.Second
	cfg.Repos = map[string]config.Repo{"demo/playground": {URL: up, Demo: true}}
	if err := demo.CheckStartup(cfg); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	db, err := store.Open(ctx, cfg.DatabasePath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	auditLog, err := audit.Open(cfg.AuditLogPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auditLog.Close() })
	qm, err := quarantine.New(cfg.QuarantineDir(), quarantine.Options{})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	realGate := demo.NewGate(cfg.DemoDir(), cfg.Demo.ResetWait)
	gate := &countingGate{inner: realGate}
	g := gateway.New(&gateway.Gateway{
		Config:     cfg,
		Policies:   policy.NewSet(policy.Default()),
		Scanners:   scanner.NewRegistry(gateway.NewSecretsScanner(nil)),
		Quarantine: qm,
		Pusher:     &upstream.Pusher{},
		Audit:      auditLog,
		Held:       db,
		Forwards:   db,
		Log:        log,
		BinaryPath: bin,
		Gate:       gate,
	})

	// The hook decision is slowed: Decide waits until the test lets it go.
	entered := make(chan struct{}, 4)
	proceed := make(chan struct{})
	hs := hook.NewServer(cfg.SocketPath(), func(ctx context.Context, req hook.Request) hook.Response {
		entered <- struct{}{}
		<-proceed
		return g.Decide(ctx, req)
	}, log)
	if err := hs.Listen(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hs.Close() })
	sctx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	go hs.Serve(sctx)

	srv := httptest.NewServer(&githttp.Server{
		Auth:   staticAuth{},
		Pushes: g,
		Log:    log,
		Repos:  func(name string) bool { _, ok := cfg.Repos[name]; return ok },
	})
	t.Cleanup(srv.Close)
	remote := strings.Replace(srv.URL, "http://", "http://v:tok@", 1) + "/demo/playground.git"

	work := filepath.Join(root, "work")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	run(t, work, "init", "--quiet", "--initial-branch=try/one")
	if err := os.WriteFile(filepath.Join(work, "a.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, work, "add", ".")
	run(t, work, "commit", "--quiet", "-m", "first")

	pushDone := make(chan error, 1)
	go func() {
		cmd := exec.Command("git", "-C", work, "push", remote, "HEAD:refs/heads/try/one")
		cmd.Env = append(os.Environ(), "HOME="+work, "GIT_TERMINAL_PROMPT=0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Logf("push output: %s", out)
		}
		pushDone <- err
	}()

	select {
	case <-entered:
	case <-time.After(60 * time.Second):
		t.Fatal("the push never reached the hook decision")
	}

	// The reset starts while the push is in flight.
	type resetOut struct {
		res demo.ResetResult
		err error
	}
	resetDone := make(chan resetOut, 1)
	go func() {
		res, err := demo.Reset(ctx, cfg, db, realGate, time.Now())
		resetDone <- resetOut{res, err}
	}()

	// It announces itself (marker) but must not wipe while the push runs.
	deadline := time.Now().Add(10 * time.Second)
	marker := filepath.Join(cfg.DemoDir(), "reset.pending")
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the reset never announced itself")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case r := <-resetDone:
		t.Fatalf("the reset finished (%+v, %v) while a push was in flight", r.res, r.err)
	case <-time.After(400 * time.Millisecond):
	}

	// A request that arrives now is refused, as a sentinel and as a 503.
	if _, err := gate.Enter(); err == nil {
		t.Fatal("Enter succeeded while a reset was waiting")
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/demo/playground.git/info/refs?service=git-receive-pack", nil)
	req.SetBasicAuth("v", "tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "60" ||
		!strings.Contains(string(body), "demo is resetting") {
		t.Errorf("advertise during a reset = %d %q (Retry-After %q), want 503 with the message",
			resp.StatusCode, body, resp.Header.Get("Retry-After"))
	}
	if err := g.Advertise(ctx, "demo/playground", io.Discard); err != gateway.ErrResetting {
		t.Errorf("Advertise during a reset = %v, want ErrResetting", err)
	}

	// Let the push finish; it must complete fully, in one Enter per request.
	close(proceed)
	select {
	case err := <-pushDone:
		if err != nil {
			t.Fatalf("the in-flight push failed: %v", err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the in-flight push did not finish")
	}
	enters, depth := gate.stats()
	if enters != 2 || depth != 1 {
		t.Errorf("one released and forwarded push entered the gate %d times (max depth %d); want 2 (advertise + receive), never nested", enters, depth)
	}

	var r resetOut
	select {
	case r = <-resetDone:
	case <-time.After(60 * time.Second):
		t.Fatal("the reset never ran after the push finished")
	}
	if r.err != nil {
		t.Fatal(r.err)
	}
	// The push was fully recorded (release + forwarded) before the wipe.
	if r.res.PrevAuditEntries != 2 {
		t.Errorf("the reset replaced %d audit entries, want the push's release and forwarded (2)", r.res.PrevAuditEntries)
	}
	entries := readAudit(t, cfg.AuditLogPath())
	if len(entries) != 1 || entries[0].Verdict != "demo-reset" {
		t.Fatalf("audit after the reset = %+v, want only demo-reset", entries)
	}
	if refs := run(t, up, "for-each-ref"); refs != "" {
		t.Errorf("upstream still has refs after the reset: %s", refs)
	}

	// The server's open audit handle still works after the in-place restart,
	// and pushes are accepted again.
	run(t, work, "branch", "-M", "try/two")
	cmd := exec.Command("git", "-C", work, "push", remote, "HEAD:refs/heads/try/two")
	cmd.Env = append(os.Environ(), "HOME="+work, "GIT_TERMINAL_PROMPT=0")
	// The decision is no longer slowed.
	go func() {
		for range entered {
		}
	}()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("push after the reset: %v\n%s", err, out)
	}
	var verdicts []string
	for _, e := range readAudit(t, cfg.AuditLogPath()) {
		verdicts = append(verdicts, e.Verdict)
	}
	if strings.Join(verdicts, ",") != "demo-reset,release,forwarded" {
		t.Errorf("audit after a post-reset push = %v, want demo-reset,release,forwarded (the open handle must survive the restart)", verdicts)
	}
	if n, err := audit.Verify(cfg.AuditLogPath()); err != nil || n != 3 {
		t.Errorf("verify = %d, %v; want 3 intact entries", n, err)
	}
}

func readAudit(t *testing.T, path string) []audit.Entry {
	t.Helper()
	var out []audit.Entry
	if _, err := audit.Walk(path, func(_ int, e audit.Entry) { out = append(out, e) }); err != nil {
		t.Fatal(err)
	}
	return out
}
