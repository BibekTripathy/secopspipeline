package dashboard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/metrics"
)

const (
	limitFloor    = 300 * time.Millisecond
	rateLimitBody = `{"code":"rate_limited","error":"too many sign-in attempts; try again later"}` + "\n"
)

// sleepRecorder replaces the failed-login sleeper: it never waits and notes
// how long each call asked for, and what the fake clock read at that moment.
type sleepRecorder struct {
	mu    sync.Mutex
	now   func() time.Time
	calls []sleepCall
}

type sleepCall struct {
	d  time.Duration
	at time.Time
}

func (s *sleepRecorder) sleep(_ context.Context, d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, sleepCall{d: d, at: s.now()})
}

func (s *sleepRecorder) take() []sleepCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.calls
	s.calls = nil
	return c
}

// limitCfg is a small, readable limiter: lockout starts at the 3rd failure,
// 10s then 20s then 40s, and the global cap is off unless a test sets it.
func limitCfg() config.AuthLimitConfig {
	return config.AuthLimitConfig{
		FreeAttempts: 3, BaseDelay: 10 * time.Second, MaxDelay: 10 * time.Minute,
		ForgetAfter: time.Hour, MaxTracked: 100, GlobalPerMinute: 0,
	}
}

type limitFixture struct {
	*fixture
	rec *sleepRecorder
	reg *metrics.Registry
}

func newLimitFixture(t *testing.T, ll config.AuthLimitConfig, mutate func(*Options)) *limitFixture {
	t.Helper()
	rec := &sleepRecorder{}
	reg := metrics.New()
	f := newFixtureWith(t, config.DashboardConfig{LoginLimit: ll}, func(o *Options) {
		o.sleep = rec.sleep
		o.FailureFloor = limitFloor
		o.Metrics = reg
		if mutate != nil {
			mutate(o)
		}
	})
	rec.now = f.now
	return &limitFixture{fixture: f, rec: rec, reg: reg}
}

// postLogin posts a login for token as if sent from remote ("ip:port") through h.
func postLogin(h http.Handler, token, remote string, hdrs map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "http://"+testHost+"/api/session", strings.NewReader(loginBody(token)))
	req.RemoteAddr = remote
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://"+testHost)
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func (f *limitFixture) from(remote, token string) *httptest.ResponseRecorder {
	return postLogin(f.srv.Handler(), token, remote, nil)
}

// wire renders status, headers (except Date) and body for byte comparison.
func wire(rr *httptest.ResponseRecorder) string {
	var keys []string
	for k := range rr.Header() {
		if k != "Date" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "%d\n", rr.Code)
	for _, k := range keys {
		fmt.Fprintf(&b, "%s: %s\n", k, strings.Join(rr.Header().Values(k), ", "))
	}
	b.WriteString("\n")
	b.Write(rr.Body.Bytes())
	return b.String()
}

const (
	ipA = "203.0.113.10:5000"
	ipB = "203.0.113.11:5000"
)

var bogusToken = auth.TokenPrefix + strings.Repeat("A", 43)

func TestLoginLockoutPerIPAndRecovery(t *testing.T) {
	f := newLimitFixture(t, limitCfg(), nil)
	secret, _ := f.token("rita", nil, auth.ScopeReview)

	for i := 1; i <= 3; i++ {
		if rr := f.from(ipA, bogusToken); rr.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d = %d, want 401", i, rr.Code)
		}
	}
	rr := f.from(ipA, bogusToken)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("after free attempts = %d, want 429", rr.Code)
	}
	if got := rr.Header().Get("Retry-After"); got != "10" {
		t.Errorf("Retry-After = %q, want 10", got)
	}
	if rr.Body.String() != rateLimitBody {
		t.Errorf("429 body = %q, want %q", rr.Body.String(), rateLimitBody)
	}
	// The correct token is refused too while locked out.
	if rr := f.from(ipA, secret); rr.Code != http.StatusTooManyRequests {
		t.Errorf("valid token while locked out = %d, want 429", rr.Code)
	}
	// A different client address is unaffected.
	if rr := f.from(ipB, secret); rr.Code != http.StatusOK {
		t.Errorf("other client = %d, want 200", rr.Code)
	}

	// Retry-After counts down with the clock.
	f.advance(4 * time.Second)
	if got := f.from(ipA, bogusToken).Header().Get("Retry-After"); got != "6" {
		t.Errorf("Retry-After after 4s = %q, want 6", got)
	}
	// Once the lockout passes, logins are allowed again.
	f.advance(6 * time.Second)
	if rr := f.from(ipA, secret); rr.Code != http.StatusOK {
		t.Errorf("after lockout = %d, want 200: %s", rr.Code, rr.Body)
	}
}

func TestLoginRateLimitIsKeyedByResolvedClient(t *testing.T) {
	f := newLimitFixture(t, limitCfg(), nil)
	h := f.srv.Handler()

	// No resolver in front: spoofed headers from an untrusted peer change
	// nothing, so rotating CF-Connecting-IP / X-Forwarded-For cannot dodge it.
	for i := 0; i < 3; i++ {
		rr := postLogin(h, bogusToken, "203.0.113.50:4000", map[string]string{
			"CF-Connecting-IP": fmt.Sprintf("198.51.100.%d", i+1),
			"X-Forwarded-For":  fmt.Sprintf("198.51.100.%d", i+100),
		})
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("spoofed %d = %d, want 401", i, rr.Code)
		}
	}
	rr := postLogin(h, bogusToken, "203.0.113.50:4000", map[string]string{"CF-Connecting-IP": "198.51.100.77"})
	if rr.Code != http.StatusTooManyRequests {
		t.Errorf("untrusted peer rotating headers = %d, want 429 (same bucket)", rr.Code)
	}

	// Through a resolver that trusts the peer, each real client has its own bucket.
	res, err := clientip.New([]string{"10.0.0.0/8"}, "CF-Connecting-IP")
	if err != nil {
		t.Fatal(err)
	}
	w := res.Wrap(h)
	const proxy = "10.1.1.1:4000"
	cf := func(ip string) map[string]string { return map[string]string{"CF-Connecting-IP": ip} }
	for _, ip := range []string{"198.51.100.1", "198.51.100.2"} {
		for i := 0; i < 3; i++ {
			if rr := postLogin(w, bogusToken, proxy, cf(ip)); rr.Code != http.StatusUnauthorized {
				t.Fatalf("%s failure %d = %d, want 401", ip, i, rr.Code)
			}
		}
	}
	if rr := postLogin(w, bogusToken, proxy, cf("198.51.100.1")); rr.Code != http.StatusTooManyRequests {
		t.Errorf("locked client behind proxy = %d, want 429", rr.Code)
	}
	if rr := postLogin(w, bogusToken, proxy, cf("198.51.100.3")); rr.Code != http.StatusUnauthorized {
		t.Errorf("third client behind the same proxy = %d, want 401 (own bucket)", rr.Code)
	}
	// An untrusted peer behind the resolver still cannot pick its bucket.
	for i := 0; i < 3; i++ {
		postLogin(w, bogusToken, "203.0.113.60:4000", cf(fmt.Sprintf("198.51.100.%d", 200+i)))
	}
	if rr := postLogin(w, bogusToken, "203.0.113.60:4000", cf("198.51.100.250")); rr.Code != http.StatusTooManyRequests {
		t.Errorf("untrusted peer with spoofed CF header = %d, want 429", rr.Code)
	}
}

func TestLoginGlobalCapTripsAcrossIPs(t *testing.T) {
	ll := limitCfg()
	ll.FreeAttempts = 100
	ll.GlobalPerMinute = 5
	f := newLimitFixture(t, ll, nil)

	for i := 0; i < 5; i++ {
		if rr := f.from(fmt.Sprintf("198.51.100.%d:1000", i+1), bogusToken); rr.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d = %d, want 401", i, rr.Code)
		}
	}
	var global *httptest.ResponseRecorder
	for i := 0; i < 3; i++ {
		global = f.from(fmt.Sprintf("198.51.100.%d:1000", i+50), bogusToken)
		if global.Code != http.StatusTooManyRequests {
			t.Fatalf("beyond the global cap = %d, want 429", global.Code)
		}
	}
	if n, err := strconv.Atoi(global.Header().Get("Retry-After")); err != nil || n < 1 {
		t.Errorf("global Retry-After = %q", global.Header().Get("Retry-After"))
	}
	if global.Body.String() != rateLimitBody {
		t.Errorf("global 429 body = %q, want the same body as per-IP: %q", global.Body.String(), rateLimitBody)
	}

	// Identical body for scope ip.
	g := newLimitFixture(t, limitCfg(), nil)
	for i := 0; i < 3; i++ {
		g.from(ipA, bogusToken)
	}
	ip := g.from(ipA, bogusToken)
	if ip.Code != http.StatusTooManyRequests || ip.Body.String() != global.Body.String() ||
		ip.Header().Get("Content-Type") != global.Header().Get("Content-Type") {
		t.Errorf("ip 429 differs from global 429:\n%s\n--\n%s", wire(ip), wire(global))
	}

	out := f.reg.Render()
	if !strings.Contains(out, `gateway_auth_rate_limited_total{listener="dashboard",scope="global"} 3`) ||
		!strings.Contains(out, `gateway_auth_rate_limited_total{listener="dashboard",scope="ip"} 0`) {
		t.Errorf("metrics lack the global refusals:\n%s", out)
	}
	// The Warn is for the trip only, once; later refusals are Debug.
	if n := strings.Count(f.logs.String(), "level=WARN msg=\"dashboard login rate limit tripped\""); n != 1 {
		t.Errorf("tripped warning logged %d times, want 1:\n%s", n, f.logs)
	}
	if !strings.Contains(f.logs.String(), "level=DEBUG msg=\"dashboard login rate limited\"") {
		t.Errorf("no debug line for later refusals:\n%s", f.logs)
	}
}

// loginCases builds one token per failure kind.
func (f *limitFixture) loginCases(t *testing.T) map[string]string {
	t.Helper()
	ctx := context.Background()
	revoked, revID := f.token("revoked-user", nil, auth.ScopeReview)
	if err := f.db.RevokeToken(ctx, revID); err != nil {
		t.Fatal(err)
	}

	u, err := f.db.CreateUser(ctx, auth.User{Username: "expired-user"})
	if err != nil {
		t.Fatal(err)
	}
	expired, tok, err := auth.NewToken(u.ID, "old", []auth.Scope{auth.ScopeReview}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	tok.ExpiresAt = &past
	if err := f.db.CreateToken(ctx, tok); err != nil {
		t.Fatal(err)
	}

	du, err := f.db.CreateUser(ctx, auth.User{Username: "disabled-user", Disabled: true})
	if err != nil {
		t.Fatal(err)
	}
	disabled, dtok, err := auth.NewToken(du.ID, "x", []auth.Scope{auth.ScopeReview}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateToken(ctx, dtok); err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"malformed": "sqg_nope", "unknown": bogusToken,
		"revoked": revoked, "expired": expired, "disabled user": disabled,
	}
}

func TestLoginRejectionsAreByteIdentical(t *testing.T) {
	ll := limitCfg()
	ll.FreeAttempts = 100
	f := newLimitFixture(t, ll, nil)
	cases := f.loginCases(t)

	base := f.from(ipA, cases["malformed"])
	if base.Code != http.StatusUnauthorized {
		t.Fatalf("malformed = %d, want 401", base.Code)
	}
	want := wire(base)
	for name, tok := range cases {
		if got := wire(f.from(ipA, tok)); got != want {
			t.Errorf("%s response differs from malformed:\n%s\n--- want\n%s", name, got, want)
		}
	}
}

func TestLoginFailureFloor(t *testing.T) {
	ll := limitCfg()
	ll.FreeAttempts = 100
	f := newLimitFixture(t, ll, nil)
	cases := f.loginCases(t)
	pushOnly, _ := f.token("pat", nil, auth.ScopePush)
	good, _ := f.token("rita", nil, auth.ScopeReview)

	check := func(name string, tok string, wantCode int) {
		t.Helper()
		start := f.now()
		if rr := f.from(ipA, tok); rr.Code != wantCode {
			t.Fatalf("%s = %d, want %d", name, rr.Code, wantCode)
		}
		calls := f.rec.take()
		if len(calls) != 1 {
			t.Fatalf("%s: %d sleeps, want exactly 1", name, len(calls))
		}
		if got := calls[0].at.Add(calls[0].d); !got.Equal(start.Add(limitFloor)) {
			t.Errorf("%s waits until %s, want start+floor %s", name, got, start.Add(limitFloor))
		}
	}
	for name, tok := range cases {
		check(name, tok, http.StatusUnauthorized)
	}
	check("missing scope", pushOnly, http.StatusForbidden)

	// Success does not sleep.
	if rr := f.from(ipA, good); rr.Code != http.StatusOK {
		t.Fatalf("success = %d", rr.Code)
	}
	if c := f.rec.take(); len(c) != 0 {
		t.Errorf("success slept: %v", c)
	}

	// Neither does a 429.
	g := newLimitFixture(t, limitCfg(), nil)
	for i := 0; i < 3; i++ {
		g.from(ipA, bogusToken)
	}
	g.rec.take()
	if rr := g.from(ipA, bogusToken); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("want 429, got %d", rr.Code)
	}
	if c := g.rec.take(); len(c) != 0 {
		t.Errorf("429 slept: %v", c)
	}
}

func TestSleepCtxReturnsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() { sleepCtx(ctx, time.Hour); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sleepCtx ignored a cancelled context")
	}
}

type failingAuth struct{}

func (failingAuth) Authenticate(context.Context, string) (auth.Identity, error) {
	return auth.Identity{}, errors.New("database is on fire")
}
func (failingAuth) TokenIdentity(context.Context, string) (auth.Identity, error) {
	return auth.Identity{}, errors.New("database is on fire")
}

func TestBackendErrorIsRefundedAndNotFloored(t *testing.T) {
	ll := limitCfg()
	ll.FreeAttempts = 2
	f := newLimitFixture(t, ll, func(o *Options) { o.Auth = failingAuth{} })
	for i := 0; i < 6; i++ {
		if rr := f.from(ipA, bogusToken); rr.Code != http.StatusInternalServerError {
			t.Fatalf("attempt %d = %d, want 500 (never 429: backend faults are refunded)", i, rr.Code)
		}
	}
	if c := f.rec.take(); len(c) != 0 {
		t.Errorf("backend error slept: %v", c)
	}
	if n := f.srv.limiter.Len(); n != 0 {
		t.Errorf("limiter tracks %d keys after refunds, want 0", n)
	}
}

func TestSuccessDoesNotResetBackoff(t *testing.T) {
	ll := limitCfg()
	ll.FreeAttempts = 5
	f := newLimitFixture(t, ll, nil)
	secret, _ := f.token("rita", nil, auth.ScopeReview)

	for i := 0; i < 4; i++ {
		if rr := f.from(ipA, bogusToken); rr.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d = %d", i, rr.Code)
		}
	}
	if rr := f.from(ipA, secret); rr.Code != http.StatusOK {
		t.Fatalf("interleaved success = %d, want 200", rr.Code)
	}
	if rr := f.from(ipA, bogusToken); rr.Code != http.StatusUnauthorized {
		t.Fatalf("fifth failure = %d, want 401", rr.Code)
	}
	if rr := f.from(ipA, bogusToken); rr.Code != http.StatusTooManyRequests {
		t.Errorf("after 4 failures, success, 1 failure = %d, want 429 (success must not reset)", rr.Code)
	}
}

func TestLoginLimitMetrics(t *testing.T) {
	ll := limitCfg()
	ll.FreeAttempts = 5
	f := newLimitFixture(t, ll, nil)
	pushOnly, _ := f.token("pat", nil, auth.ScopePush)

	if out := f.reg.Render(); !strings.Contains(out, `gateway_dashboard_login_failures_total{reason="invalid_token"} 0`) {
		t.Fatalf("counters not seeded:\n%s", out)
	}
	for i := 0; i < 3; i++ {
		f.from(ipA, bogusToken)
	}
	f.from(ipA, pushOnly)   // 4th charge, 403
	f.from(ipA, bogusToken) // 5th charge, starts a lockout
	if rr := f.from(ipA, bogusToken); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("want 429, got %d", rr.Code)
	}
	out := f.reg.Render()
	for _, want := range []string{
		`gateway_dashboard_login_failures_total{reason="invalid_token"} 4`,
		`gateway_dashboard_login_failures_total{reason="missing_scope"} 1`,
		`gateway_auth_rate_limited_total{listener="dashboard",scope="ip"} 1`,
		`gateway_auth_rate_limited_total{listener="dashboard",scope="global"} 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics lack %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "203.0.113") {
		t.Errorf("metrics leak a client address:\n%s", out)
	}
	if n := strings.Count(f.logs.String(), "dashboard login: client locked out"); n != 1 {
		t.Errorf("lockout warning logged %d times, want 1:\n%s", n, f.logs)
	}
}

func TestFailedLoginsNeverTouchTheAuditLog(t *testing.T) {
	d := newDataFixture(t, 0)
	appendAudit(t, d.auditLog, 3)
	before, err := os.ReadFile(d.auditPath)
	if err != nil || len(before) == 0 {
		t.Fatalf("audit file: %v (%d bytes)", err, len(before))
	}
	pushOnly, _ := d.token("pat", nil, auth.ScopePush)

	var n401, n429 int
	for i := 0; i < 200; i++ {
		tok := bogusToken
		if i%7 == 0 {
			tok = pushOnly
		}
		remote := fmt.Sprintf("198.51.100.%d:4000", i%8+1)
		switch rr := postLogin(d.srv.Handler(), tok, remote, nil); rr.Code {
		case http.StatusUnauthorized, http.StatusForbidden:
			n401++
		case http.StatusTooManyRequests:
			n429++
		default:
			t.Fatalf("attempt %d = %d", i, rr.Code)
		}
	}
	if n401 == 0 || n429 == 0 {
		t.Fatalf("want a mix of rejections and 429s, got %d and %d", n401, n429)
	}
	after, err := os.ReadFile(d.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("audit log changed by failed logins (%d -> %d bytes)", len(before), len(after))
	}
}

func TestLoginLogsNeverContainTokenMaterial(t *testing.T) {
	ll := limitCfg()
	ll.FreeAttempts = 2
	f := newLimitFixture(t, ll, nil)
	cases := f.loginCases(t)
	pushOnly, _ := f.token("pat", nil, auth.ScopePush)
	cases["push-only"] = pushOnly

	for _, tok := range cases {
		f.from(ipA, tok)
		f.from(ipB, tok)
	}
	out := f.logs.String()
	for _, want := range []string{"dashboard login refused", "dashboard login: client locked out", "dashboard login rate limited"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected log line %q, got:\n%s", want, out)
		}
	}
	for name, tok := range cases {
		for what, material := range map[string]string{"token": tok, "digest": auth.Digest(tok), "prefix": tok[:min(12, len(tok))]} {
			if strings.Contains(out, material) {
				t.Errorf("logs contain the %s of the %s token", what, name)
			}
		}
	}
}

// With an anonymiser on the resolver (demo mode) the login limiter is keyed by
// the visitor, so two addresses that map to one visitor share a lockout; with
// none (normal mode) the key stays the client address.
func TestLoginRateLimitKeyIsTheVisitorWhenSet(t *testing.T) {
	probe := func(anon func(netip.Addr) string) (second int) {
		f := newLimitFixture(t, limitCfg(), nil)
		res, err := clientip.New(nil, "")
		if err != nil {
			t.Fatal(err)
		}
		if anon != nil {
			res.SetAnonymiser(anon)
		}
		w := res.Wrap(f.srv.Handler())
		for i := 0; i < 3; i++ {
			if rr := postLogin(w, bogusToken, ipA, nil); rr.Code != http.StatusUnauthorized {
				t.Fatalf("failure %d = %d, want 401", i, rr.Code)
			}
		}
		return postLogin(w, bogusToken, ipB, nil).Code
	}
	if got := probe(func(netip.Addr) string { return "demo-visitor:one" }); got != http.StatusTooManyRequests {
		t.Errorf("two addresses, one visitor: second = %d, want 429 (shared key)", got)
	}
	if got := probe(nil); got != http.StatusUnauthorized {
		t.Errorf("no anonymiser: other address = %d, want 401 (own key, as today)", got)
	}
}
