package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

func demoRT(t *testing.T) (*demoRuntime, *store.DB, string) {
	t.Helper()
	cfgPath, db, _, _ := demoCLIEnv(t, true)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	return newDemoRuntime(cfg, db, quietLog()), db, cfgPath
}

func TestPrepareCreatesTheDisabledReservedUser(t *testing.T) {
	ctx := context.Background()
	rt, db, _ := demoRT(t)
	if err := rt.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	u, err := db.UserByUsername(ctx, "demo-visitor")
	if err != nil {
		t.Fatalf("reserved user missing: %v", err)
	}
	if !u.Disabled {
		t.Error("the reserved user is enabled; no token may ever authenticate as it")
	}
	secret, tok, err := auth.NewToken(u.ID, "t", []auth.Scope{auth.ScopePush}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateToken(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Authenticate(ctx, secret); !errors.Is(err, store.ErrUserDisabled) {
		t.Errorf("authenticate as the reserved user = %v, want ErrUserDisabled", err)
	}

	// A restart finds it and keeps its id.
	rt2 := newDemoRuntime(rt.cfg, db, quietLog())
	if err := rt2.Prepare(ctx); err != nil {
		t.Fatalf("second Prepare: %v", err)
	}
	if rt2.visitor.ID != u.ID {
		t.Errorf("reserved user id changed: %s -> %s", u.ID, rt2.visitor.ID)
	}
}

func TestPrepareRefusesAnEnabledDemoVisitorUser(t *testing.T) {
	rt, db, _ := demoRT(t)
	if _, err := db.CreateUser(context.Background(), auth.User{Username: "demo-visitor"}); err != nil {
		t.Fatal(err)
	}
	err := rt.Prepare(context.Background())
	if err == nil || !strings.Contains(err.Error(), "demo-visitor") || !strings.Contains(err.Error(), "enabled") {
		t.Errorf("Prepare = %v, want a clear refusal naming the enabled user", err)
	}
}

func TestNormalModeCreatesNothingForVisitors(t *testing.T) {
	cfgPath, db, _, _ := demoCLIEnv(t, false)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	rt := newDemoRuntime(cfg, db, quietLog())
	if rt != nil {
		t.Fatalf("runtime = %+v, want nil", rt)
	}
	if rt.Anonymiser() != nil || rt.Admit() != nil || rt.GitAccess(0) != nil {
		t.Error("a nil runtime must hand serve nil anonymiser, admission and git access")
	}
	if _, err := db.UserByUsername(context.Background(), "demo-visitor"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("normal mode has a demo-visitor user: %v", err)
	}
	// And a client resolved without an anonymiser has no visitor.
	var info clientip.Info
	h, _, err := clientIPHandlers(cfg, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { info = clientip.From(r) }), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "198.51.100.7:1"
	h.ServeHTTP(httptest.NewRecorder(), r)
	if info.Visitor != "" || info.ClientString() != "198.51.100.7" {
		t.Errorf("normal mode info = %+v", info)
	}
}

func TestVisitorSaltRotatesOnReset(t *testing.T) {
	ctx := context.Background()
	rt, _, cfgPath := demoRT(t)
	if err := rt.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.InitialReset(ctx); err != nil {
		t.Fatal(err)
	}
	rt.Watcher.Check()
	a := netip.MustParseAddr("203.0.113.77")
	before := rt.Anonymiser()(a)
	if again := rt.Anonymiser()(a); again != before {
		t.Fatalf("same address, same epoch: %s vs %s", before, again)
	}

	var out bytes.Buffer
	if err := runDemoTo(&out, []string{"reset", "-config", cfgPath}); err != nil {
		t.Fatal(err)
	}
	if !rt.Watcher.Check() {
		t.Fatal("the watcher did not see the reset")
	}
	if after := rt.Anonymiser()(a); after == before {
		t.Errorf("visitor hash %s survived the reset", before)
	}
}

func TestGitAccessAnonymousIdentityAndCaps(t *testing.T) {
	ctx := context.Background()
	rt, db, _ := demoRT(t)
	if err := rt.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	caps := rt.cfg.Demo.Caps
	reserved, err := db.UserByUsername(ctx, "demo-visitor")
	if err != nil {
		t.Fatal(err)
	}

	// Body cap: the smaller of scan.max_push_bytes and the demo cap.
	if got := rt.GitAccess(0).MaxBodyBytes; got != caps.MaxPushBytes {
		t.Errorf("no scan cap: MaxBodyBytes = %d, want %d", got, caps.MaxPushBytes)
	}
	if got := rt.GitAccess(1 << 40).MaxBodyBytes; got != caps.MaxPushBytes {
		t.Errorf("larger scan cap: MaxBodyBytes = %d, want %d", got, caps.MaxPushBytes)
	}
	if got := rt.GitAccess(1000).MaxBodyBytes; got != 1000 {
		t.Errorf("smaller scan cap: MaxBodyBytes = %d, want 1000", got)
	}
	acc := rt.GitAccess(0)
	if acc.PushesPerMinute != caps.PushesPerIPPerMinute || acc.PushBurst != caps.PushBurst {
		t.Errorf("push rate = %d/%d, want the demo caps", acc.PushesPerMinute, acc.PushBurst)
	}
	if !acc.IsDemoRepo("d") || acc.IsDemoRepo("other") {
		t.Error("IsDemoRepo does not follow the config")
	}

	// The identity: reserved user id, hashed name, push scope, demo repos.
	h, _, err := clientIPHandlersAnon(rt.cfg, rt.Anonymiser(), http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		id := acc.Anonymous(r)
		if id.User.ID != reserved.ID || id.TokenID != "" {
			t.Errorf("identity = %+v", id)
		}
		if !strings.HasPrefix(id.User.Username, "demo-visitor:") || len(id.User.Username) != len("demo-visitor:")+16 ||
			strings.Contains(id.User.Username, "198.51.100.7") {
			t.Errorf("username = %q, want demo-visitor:<16 hex>", id.User.Username)
		}
		if !id.HasScope(auth.ScopePush) || id.HasScope(auth.ScopeReview) || !id.CanAccess("d") || id.CanAccess("other") {
			t.Errorf("scopes/repos wrong: %+v", id)
		}
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "198.51.100.7:1"
	h.ServeHTTP(httptest.NewRecorder(), r)

	// Even a request that bypassed the resolver gets a hashed name.
	bare := httptest.NewRequest("GET", "/", nil)
	bare.RemoteAddr = "198.51.100.7:1"
	if name := acc.Anonymous(bare).User.Username; strings.Contains(name, "198.51.100.7") || !strings.HasPrefix(name, "demo-visitor:") {
		t.Errorf("unresolved request username = %q", name)
	}
}

func TestAnonymisedLogsNeverHoldTheAddress(t *testing.T) {
	rt, _, _ := demoRT(t)
	if err := rt.Prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	lg := slog.New(slog.NewTextHandler(&buf, nil))
	h, _, err := clientIPHandlersAnon(rt.cfg, rt.Anonymiser(), http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		lg.Info("request", clientip.From(r).LogAttrs()...)
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "198.51.100.7:1"
	h.ServeHTTP(httptest.NewRecorder(), r)
	if out := buf.String(); strings.Contains(out, "198.51.100.7") || !strings.Contains(out, "client_ip=demo-visitor:") {
		t.Errorf("log = %q", out)
	}
}
