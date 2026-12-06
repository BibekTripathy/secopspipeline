package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/dashboard"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestNormalModeBuildsNoDemoComponents(t *testing.T) {
	cfg := config.Default()
	if rt := newDemoRuntime(cfg, nil, quietLog()); rt != nil {
		t.Errorf("newDemoRuntime in normal mode = %+v, want nil (no gate, timer or watcher)", rt)
	}
	var rt *demoRuntime
	if g := rt.Gate(); g != nil {
		t.Errorf("Gate() of a nil runtime = %#v, want the nil interface", g)
	}
	if g := demoGate(cfg); g != nil {
		t.Errorf("demoGate in normal mode = %#v, want nil", g)
	}
	// And in demo mode the CLIs get a real gate.
	cfg.Demo.Enabled = true
	if g := demoGate(cfg); g == nil {
		t.Error("demoGate in demo mode = nil, want a gate")
	}
}

type dashSession struct {
	srv    *dashboard.Server
	cookie *http.Cookie
}

func (s dashSession) get(path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "http://dash.test"+path, nil)
	req.AddCookie(s.cookie)
	rr := httptest.NewRecorder()
	s.srv.Handler().ServeHTTP(rr, req)
	return rr
}

func dashLogin(t *testing.T, db *store.DB, srv *dashboard.Server, user string) dashSession {
	t.Helper()
	ctx := context.Background()
	u, err := db.CreateUser(ctx, auth.User{Username: user})
	if err != nil {
		t.Fatal(err)
	}
	secret, tok, err := auth.NewToken(u.ID, "t", []auth.Scope{auth.ScopeReview}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateToken(ctx, tok); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"token": secret})
	req := httptest.NewRequest("POST", "http://dash.test/api/session", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://dash.test")
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || len(rr.Result().Cookies()) != 1 {
		t.Fatalf("login = %d: %s", rr.Code, rr.Body)
	}
	return dashSession{srv: srv, cookie: rr.Result().Cookies()[0]}
}

// A `gateway demo reset` run as another process (here a second store handle
// on the same files) is observed by the running server's watcher within one
// Check: admin sessions end and the overview is rebuilt, intact.
func TestCLIResetIsObservedByRunningDashboard(t *testing.T) {
	cfgPath, db, _, auditPath := demoCLIEnv(t, true)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rt := newDemoRuntime(cfg, db, quietLog())
	// First run: no epoch yet, so serve starts from a known empty state.
	if did, err := rt.InitialReset(ctx); err != nil || !did {
		t.Fatalf("InitialReset = %v, %v; want a reset on first run", did, err)
	}
	if did, err := rt.InitialReset(ctx); err != nil || did {
		t.Fatalf("second InitialReset = %v, %v; want none once an epoch exists", did, err)
	}
	if n, err := audit.Verify(auditPath); err != nil || n != 1 {
		t.Fatalf("audit after the first reset = %d, %v; want one demo-reset entry", n, err)
	}
	rt.Watcher.Check() // record the starting epoch, as serve does

	// The server's view: an audit handle held open, and a dashboard.
	auditLog, err := audit.Open(cfg.AuditLogPath())
	if err != nil {
		t.Fatal(err)
	}
	defer auditLog.Close()
	srv, err := dashboard.New(dashboard.Options{
		Auth: db, Log: quietLog(),
		Config: config.DashboardConfig{SessionTTL: time.Hour, Enabled: true},
		Data: dashboard.Data{
			DB:        db,
			AuditPath: cfg.AuditLogPath(),
			Reviewer:  &gateway.Reviewer{Config: cfg, DB: db, Audit: auditLog, Gate: rt.Gate()},
		},
		FailureFloor: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	fired := 0
	rt.Watcher.OnReset(func(string) { fired++ })
	rt.Watcher.OnReset(func(string) { srv.ResetState() })

	if _, err := auditLog.Append(audit.Entry{PushID: "p1", Verdict: "release", Actor: "v"}); err != nil {
		t.Fatal(err)
	}
	old := dashLogin(t, db, srv, "rita")
	if rr := old.get("/api/overview"); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"released":1`) {
		t.Fatalf("overview before the reset = %d %s", rr.Code, rr.Body)
	}
	if rt.Watcher.Check() {
		t.Fatal("the watcher fired without a reset")
	}

	// `gateway demo reset` in "another process": its own store handle.
	var out bytes.Buffer
	if err := runDemoTo(&out, []string{"reset", "-config", cfgPath}); err != nil {
		t.Fatalf("cli reset: %v", err)
	}
	if !rt.Watcher.Check() || fired != 1 {
		t.Fatalf("the watcher did not observe the CLI reset exactly once (fired %d)", fired)
	}

	if rr := old.get("/api/overview"); rr.Code != http.StatusUnauthorized {
		t.Errorf("session after the reset = %d, want 401", rr.Code)
	}
	fresh := dashLogin(t, db, srv, "rita2")
	rr := fresh.get("/api/overview")
	var o struct {
		AuditIntact bool `json:"audit_intact"`
		Released    int  `json:"released"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &o); err != nil {
		t.Fatal(err)
	}
	if !o.AuditIntact || o.Released != 0 {
		t.Errorf("overview after the reset = %s, want intact and empty", rr.Body)
	}

	// The open handle keeps working on the restarted chain.
	if _, err := auditLog.Append(audit.Entry{PushID: "p2", Verdict: "release", Actor: "v"}); err != nil {
		t.Fatal(err)
	}
	if n, err := audit.Verify(auditPath); err != nil || n != 2 {
		t.Errorf("audit = %d, %v; want the demo-reset entry plus one append", n, err)
	}
	if rr := fresh.get("/api/overview"); !strings.Contains(rr.Body.String(), `"released":1`) || !strings.Contains(rr.Body.String(), `"audit_intact":true`) {
		t.Errorf("overview after a post-reset push = %s", rr.Body)
	}
}

// The timer resets on the schedule, tells the watcher at once, and stops on
// context cancellation.
func TestRunTimerResetsOnSchedule(t *testing.T) {
	cfgPath, db, _, auditPath := demoCLIEnv(t, true)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Demo.ResetInterval = time.Second // UTC multiples of one second
	rt := newDemoRuntime(cfg, db, quietLog())
	if _, err := rt.InitialReset(context.Background()); err != nil {
		t.Fatal(err)
	}
	rt.Watcher.Check()
	seen := make(chan string, 8)
	rt.Watcher.OnReset(func(e string) { seen <- e })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { rt.RunTimer(ctx); close(done) }()
	select {
	case <-seen:
	case <-time.After(10 * time.Second):
		t.Fatal("the timer never reset the demo")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("RunTimer did not stop on cancel")
	}
	if n, err := audit.Verify(auditPath); err != nil || n != 1 {
		t.Errorf("audit = %d, %v; want a fresh single-entry chain after the scheduled reset", n, err)
	}
}
