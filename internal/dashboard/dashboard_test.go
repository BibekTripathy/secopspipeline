package dashboard

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

const testHost = "gw.test"

// fixture is a Server over a real store, with a captured log, a movable clock
// and a test-only protected route standing in for the later data endpoints.
type fixture struct {
	t     *testing.T
	db    *store.DB
	path  string // the store's SQLite file, for tests that need a raw write
	srv   *Server
	logs  *bytes.Buffer
	mu    sync.Mutex
	clock time.Time
}

func (f *fixture) now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.clock
}

func (f *fixture) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clock = f.clock.Add(d)
}

func newFixture(t *testing.T, cfg config.DashboardConfig) *fixture {
	t.Helper()
	return newFixtureWith(t, cfg, nil)
}

// newFixtureWith is newFixture with a hook to adjust the Options (the data
// tests add their dependencies there).
func newFixtureWith(t *testing.T, cfg config.DashboardConfig, mutate func(*Options)) *fixture {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "gateway.db")
	db, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	f := &fixture{t: t, db: db, path: dbPath, logs: &bytes.Buffer{}, clock: time.Now()}
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = 8 * time.Hour
	}
	opts := Options{
		Auth:   db,
		Log:    slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Config: cfg,
		Now:    f.now,
		// Keep the failed-login floor from slowing every test; the floor
		// itself is tested in login_limit_test.go.
		FailureFloor: time.Millisecond,
	}
	if mutate != nil {
		mutate(&opts)
	}
	srv, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	f.srv = srv

	// Test-only data route: reports who is calling and whether they may see
	// the repo named in ?repo=. State-changing methods are CSRF-protected.
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := PrincipalFrom(r.Context())
		if !ok {
			t.Error("handler ran without a Principal")
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"user": p.Username, "user_id": p.UserID, "token_id": p.TokenID,
			"can_access": p.CanAccess(r.URL.Query().Get("repo")),
		})
	})
	srv.router.handle(http.MethodGet, "/api/test/echo", srv.protect(echo))
	srv.router.handle(http.MethodPost, "/api/test/echo", srv.protect(echo))
	return f
}

// token creates a user with one token and returns the secret and token id.
func (f *fixture) token(username string, repos []string, scopes ...auth.Scope) (secret, tokenID string) {
	f.t.Helper()
	ctx := context.Background()
	u, err := f.db.CreateUser(ctx, auth.User{Username: username})
	if err != nil {
		f.t.Fatalf("CreateUser: %v", err)
	}
	secret, tok, err := auth.NewToken(u.ID, "test", scopes, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	tok.Repos = repos
	if err := f.db.CreateToken(ctx, tok); err != nil {
		f.t.Fatalf("CreateToken: %v", err)
	}
	return secret, tok.ID
}

type reqOpt func(*http.Request)

func withOrigin(o string) reqOpt { return func(r *http.Request) { r.Header.Set("Origin", o) } }
func withCSRF(c string) reqOpt   { return func(r *http.Request) { r.Header.Set("X-CSRF-Token", c) } }
func withCookie(c *http.Cookie) reqOpt {
	return func(r *http.Request) {
		if c != nil {
			r.AddCookie(c)
		}
	}
}
func withTLS() reqOpt {
	return func(r *http.Request) { r.TLS = &tls.ConnectionState{} }
}

func (f *fixture) do(method, target, body string, opts ...reqOpt) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequest(method, "http://"+testHost+target, strings.NewReader(body))
	for _, o := range opts {
		o(req)
	}
	rr := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(rr, req)
	return rr
}

func loginBody(token string) string {
	b, _ := json.Marshal(map[string]string{"token": token})
	return string(b)
}

func jsonCT(r *http.Request) { r.Header.Set("Content-Type", "application/json") }

// login performs a successful login and returns the cookie and CSRF token.
func (f *fixture) login(secret string) (*http.Cookie, string) {
	f.t.Helper()
	rr := f.do("POST", "/api/session", loginBody(secret), jsonCT, withOrigin("http://"+testHost))
	if rr.Code != http.StatusOK {
		f.t.Fatalf("login = %d: %s", rr.Code, rr.Body)
	}
	var v sessionView
	if err := json.Unmarshal(rr.Body.Bytes(), &v); err != nil {
		f.t.Fatal(err)
	}
	cookies := rr.Result().Cookies()
	if len(cookies) != 1 {
		f.t.Fatalf("want 1 cookie, got %d", len(cookies))
	}
	return cookies[0], v.CSRFToken
}

func errorOf(t *testing.T, rr *httptest.ResponseRecorder) string {
	t.Helper()
	var e struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &e); err != nil {
		t.Fatalf("body is not a JSON error: %q", rr.Body)
	}
	return e.Error
}

func TestLoginOriginChecks(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{})
	secret, _ := f.token("rita", nil, auth.ScopeReview)
	body := loginBody(secret)

	if rr := f.do("POST", "/api/session", body, jsonCT); rr.Code != http.StatusForbidden {
		t.Errorf("no Origin = %d, want 403", rr.Code)
	}
	for _, origin := range []string{"http://evil.example", "null", "https://" + testHost, "http://" + testHost + ":81"} {
		if rr := f.do("POST", "/api/session", body, jsonCT, withOrigin(origin)); rr.Code != http.StatusForbidden {
			t.Errorf("Origin %q = %d, want 403", origin, rr.Code)
		}
	}
	if rr := f.do("POST", "/api/session", body, jsonCT, withOrigin("http://"+testHost)); rr.Code != http.StatusOK {
		t.Errorf("same Origin = %d, want 200: %s", rr.Code, rr.Body)
	}
}

func TestLoginConfiguredOrigin(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{Origin: "https://reviews.example.com"})
	secret, _ := f.token("rita", nil, auth.ScopeReview)
	body := loginBody(secret)

	// Behind a TLS proxy the request looks like plain HTTP to some internal
	// host; only the configured public origin is acceptable.
	if rr := f.do("POST", "/api/session", body, jsonCT, withOrigin("http://"+testHost)); rr.Code != http.StatusForbidden {
		t.Errorf("request-derived origin = %d, want 403 when origin is configured", rr.Code)
	}
	rr := f.do("POST", "/api/session", body, jsonCT, withOrigin("https://reviews.example.com"))
	if rr.Code != http.StatusOK {
		t.Fatalf("configured origin = %d, want 200: %s", rr.Code, rr.Body)
	}
	c := rr.Result().Cookies()[0]
	if !c.Secure || c.Name != cookieNameTLS {
		t.Errorf("https origin config should yield the Secure __Host- cookie, got %+v", c)
	}
}

func TestLoginRejections(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{})
	pushSecret, _ := f.token("pat", nil, auth.ScopePush)
	revSecret, revID := f.token("rita", nil, auth.ScopeReview)
	origin := withOrigin("http://" + testHost)

	if rr := f.do("POST", "/api/session", loginBody(revSecret), origin); rr.Code != http.StatusUnsupportedMediaType {
		t.Errorf("no content type = %d, want 415", rr.Code)
	}
	if rr := f.do("POST", "/api/session", loginBody(revSecret), origin,
		func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }); rr.Code != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain = %d, want 415", rr.Code)
	}
	if rr := f.do("POST", "/api/session", "not json", origin, jsonCT); rr.Code != http.StatusBadRequest {
		t.Errorf("garbage body = %d, want 400", rr.Code)
	}
	big := `{"token":"` + strings.Repeat("a", maxLoginBody) + `"}`
	if rr := f.do("POST", "/api/session", big, origin, jsonCT); rr.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body = %d, want 413", rr.Code)
	}

	bogus := auth.TokenPrefix + strings.Repeat("A", 43)
	for name, tok := range map[string]string{"unknown": bogus, "malformed": "sqg_nope", "nonsense": "x"} {
		rr := f.do("POST", "/api/session", loginBody(tok), origin, jsonCT)
		if rr.Code != http.StatusUnauthorized || errorOf(t, rr) != "invalid, expired or revoked token" {
			t.Errorf("%s token = %d %q, want 401", name, rr.Code, rr.Body)
		}
		if len(rr.Result().Cookies()) != 0 {
			t.Errorf("%s token set a cookie", name)
		}
	}

	rr := f.do("POST", "/api/session", loginBody(pushSecret), origin, jsonCT)
	if rr.Code != http.StatusForbidden || errorOf(t, rr) != "this token lacks the review scope" {
		t.Errorf("push-only token = %d %q, want 403 review scope", rr.Code, rr.Body)
	}
	if len(rr.Result().Cookies()) != 0 {
		t.Error("push-only login set a cookie")
	}

	if err := f.db.RevokeToken(context.Background(), revID); err != nil {
		t.Fatal(err)
	}
	if rr := f.do("POST", "/api/session", loginBody(revSecret), origin, jsonCT); rr.Code != http.StatusUnauthorized {
		t.Errorf("revoked token = %d, want 401", rr.Code)
	}
}

func TestLoginSuccessAndCookie(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{})
	revSecret, _ := f.token("rita", nil, auth.ScopeReview)
	adminSecret, _ := f.token("ada", nil, auth.ScopeAdmin)

	rr := f.do("POST", "/api/session", loginBody(revSecret), jsonCT, withOrigin("http://"+testHost))
	if rr.Code != http.StatusOK {
		t.Fatalf("review login = %d: %s", rr.Code, rr.Body)
	}
	var v sessionView
	if err := json.Unmarshal(rr.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v.User != "rita" || len(v.Scopes) != 1 || v.Scopes[0] != "review" || len(v.CSRFToken) < 40 || v.ExpiresAt == "" {
		t.Errorf("unexpected session view %+v", v)
	}
	c := rr.Result().Cookies()[0]
	if c.Name != cookieNamePlain || !c.HttpOnly || c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
		t.Errorf("plain-HTTP cookie wrong: %+v", c)
	}
	if want := int((8 * time.Hour).Seconds()); c.MaxAge < want-5 || c.MaxAge > want {
		t.Errorf("MaxAge = %d, want ~%d", c.MaxAge, want)
	}
	if c.Expires.IsZero() {
		t.Error("cookie has no Expires")
	}
	if len(c.Value) != 43 { // 32 bytes, unpadded base64url
		t.Errorf("session id length = %d, want 43", len(c.Value))
	}

	// Over TLS: __Host- prefix and Secure.
	rr = f.do("POST", "/api/session", loginBody(revSecret), jsonCT, withTLS(), withOrigin("https://"+testHost))
	if rr.Code != http.StatusOK {
		t.Fatalf("TLS login = %d: %s", rr.Code, rr.Body)
	}
	c = rr.Result().Cookies()[0]
	if c.Name != "__Host-sqg_dashboard" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
		t.Errorf("TLS cookie wrong: %+v", c)
	}

	// Admin implies every scope, review included.
	if rr := f.do("POST", "/api/session", loginBody(adminSecret), jsonCT, withOrigin("http://"+testHost)); rr.Code != http.StatusOK {
		t.Errorf("admin login = %d, want 200: %s", rr.Code, rr.Body)
	}
}

func TestCookieNameFollowsScheme(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{})
	secret, _ := f.token("rita", nil, auth.ScopeReview)
	cookie, _ := f.login(secret) // plain-HTTP login: unprefixed cookie

	// On a TLS request only the __Host- cookie counts, so the plain one is ignored.
	if rr := f.do("GET", "/api/test/echo", "", withTLS(), withCookie(cookie)); rr.Code != http.StatusUnauthorized {
		t.Errorf("plain cookie on TLS request = %d, want 401", rr.Code)
	}
	if rr := f.do("GET", "/api/test/echo", "", withCookie(cookie)); rr.Code != http.StatusOK {
		t.Errorf("plain cookie on plain request = %d, want 200", rr.Code)
	}
}

func TestProtectedRouteAuthorisation(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{})
	secret, tokenID := f.token("rita", []string{"acme/*"}, auth.ScopeReview)
	cookie, _ := f.login(secret)

	if rr := f.do("GET", "/api/test/echo", ""); rr.Code != http.StatusUnauthorized {
		t.Errorf("no cookie = %d, want 401", rr.Code)
	}
	if rr := f.do("GET", "/api/test/echo", "", withCookie(&http.Cookie{Name: cookieNamePlain, Value: "forged"})); rr.Code != http.StatusUnauthorized {
		t.Errorf("forged cookie = %d, want 401", rr.Code)
	}

	rr := f.do("GET", "/api/test/echo?repo=acme/api", "", withCookie(cookie))
	if rr.Code != http.StatusOK {
		t.Fatalf("review session = %d: %s", rr.Code, rr.Body)
	}
	var got struct {
		User      string `json:"user"`
		UserID    string `json:"user_id"`
		TokenID   string `json:"token_id"`
		CanAccess bool   `json:"can_access"`
	}
	json.Unmarshal(rr.Body.Bytes(), &got)
	if got.User != "rita" || got.TokenID != tokenID || got.UserID == "" || !got.CanAccess {
		t.Errorf("identity = %+v", got)
	}
	rr = f.do("GET", "/api/test/echo?repo=other/api", "", withCookie(cookie))
	json.Unmarshal(rr.Body.Bytes(), &got)
	if got.CanAccess {
		t.Error("CanAccess(other/api) = true despite acme/* allowlist")
	}

	// Revocation takes effect on the very next request and destroys the session.
	if err := f.db.RevokeToken(context.Background(), tokenID); err != nil {
		t.Fatal(err)
	}
	rr = f.do("GET", "/api/test/echo", "", withCookie(cookie))
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("after revoke = %d, want 401", rr.Code)
	}
	if len(f.srv.sessions.byID) != 0 {
		t.Error("revoked session was not destroyed")
	}
}

func TestExpiredSession(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{SessionTTL: time.Hour})
	secret, _ := f.token("rita", nil, auth.ScopeReview)
	cookie, _ := f.login(secret)

	f.advance(59 * time.Minute)
	if rr := f.do("GET", "/api/test/echo", "", withCookie(cookie)); rr.Code != http.StatusOK {
		t.Fatalf("before expiry = %d, want 200", rr.Code)
	}
	f.advance(2 * time.Minute)
	if rr := f.do("GET", "/api/test/echo", "", withCookie(cookie)); rr.Code != http.StatusUnauthorized {
		t.Errorf("after expiry = %d, want 401", rr.Code)
	}
	if len(f.srv.sessions.byID) != 0 {
		t.Error("expired session was not pruned")
	}
}

func TestExpiredSessionsPrunedOnLogin(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{SessionTTL: time.Hour})
	secret, _ := f.token("rita", nil, auth.ScopeReview)
	f.login(secret)
	f.login(secret)
	f.advance(2 * time.Hour)
	f.login(secret)
	if n := len(f.srv.sessions.byID); n != 1 {
		t.Errorf("sessions after prune = %d, want 1", n)
	}
}

func TestCSRF(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{})
	secret, _ := f.token("rita", nil, auth.ScopeReview)
	cookie, csrf := f.login(secret)
	same := withOrigin("http://" + testHost)

	tests := []struct {
		name string
		opts []reqOpt
		want int
	}{
		{"no token", []reqOpt{withCookie(cookie), same}, 403},
		{"wrong token", []reqOpt{withCookie(cookie), same, withCSRF("nope")}, 403},
		{"prefix of token", []reqOpt{withCookie(cookie), same, withCSRF(csrf[:10])}, 403},
		{"foreign origin", []reqOpt{withCookie(cookie), withOrigin("http://evil.example"), withCSRF(csrf)}, 403},
		{"no origin", []reqOpt{withCookie(cookie), withCSRF(csrf)}, 403},
		{"correct", []reqOpt{withCookie(cookie), same, withCSRF(csrf)}, 200},
	}
	for _, tt := range tests {
		rr := f.do("POST", "/api/test/echo", "{}", tt.opts...)
		if rr.Code != tt.want {
			t.Errorf("%s = %d, want %d", tt.name, rr.Code, tt.want)
		}
		if tt.want == 403 && errorOf(t, rr) != "missing or invalid CSRF token" {
			t.Errorf("%s message = %q", tt.name, rr.Body)
		}
	}
	// Safe methods need no CSRF header.
	if rr := f.do("GET", "/api/test/echo", "", withCookie(cookie)); rr.Code != http.StatusOK {
		t.Errorf("GET = %d, want 200", rr.Code)
	}
	// No session beats CSRF: 401, not 403.
	if rr := f.do("POST", "/api/test/echo", "{}", same, withCSRF(csrf)); rr.Code != http.StatusUnauthorized {
		t.Errorf("POST without session = %d, want 401", rr.Code)
	}
}

func TestLogout(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{})
	secret, _ := f.token("rita", nil, auth.ScopeReview)
	cookie, csrf := f.login(secret)
	same := withOrigin("http://" + testHost)

	if rr := f.do("DELETE", "/api/session", "", withCookie(cookie), same); rr.Code != http.StatusForbidden {
		t.Errorf("DELETE without CSRF = %d, want 403", rr.Code)
	}
	if rr := f.do("GET", "/api/session", "", withCookie(cookie)); rr.Code != http.StatusOK {
		t.Fatalf("session should survive a refused logout, got %d", rr.Code)
	}

	rr := f.do("DELETE", "/api/session", "", withCookie(cookie), same, withCSRF(csrf))
	if rr.Code != http.StatusNoContent {
		t.Fatalf("DELETE = %d, want 204", rr.Code)
	}
	cleared := rr.Result().Cookies()
	if len(cleared) != 1 || cleared[0].Name != cookieNamePlain || cleared[0].MaxAge >= 0 || !cleared[0].HttpOnly {
		t.Errorf("logout cookie not cleared: %+v", cleared)
	}
	if rr := f.do("GET", "/api/session", "", withCookie(cookie)); rr.Code != http.StatusUnauthorized {
		t.Errorf("GET after logout = %d, want 401", rr.Code)
	}
}

func TestGetSessionMatchesLogin(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{})
	secret, _ := f.token("rita", nil, auth.ScopeReview)
	cookie, csrf := f.login(secret)
	rr := f.do("GET", "/api/session", "", withCookie(cookie))
	var v sessionView
	if err := json.Unmarshal(rr.Body.Bytes(), &v); err != nil || rr.Code != 200 {
		t.Fatalf("GET /api/session = %d %q", rr.Code, rr.Body)
	}
	if v.User != "rita" || v.CSRFToken != csrf {
		t.Errorf("view = %+v, want same csrf as login", v)
	}
}

var securityHeaderWant = map[string]string{
	"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; " +
		"connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
	"X-Content-Type-Options":     "nosniff",
	"Referrer-Policy":            "no-referrer",
	"X-Frame-Options":            "DENY",
	"Cross-Origin-Opener-Policy": "same-origin",
}

func TestSecurityHeadersEverywhere(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{})
	asset := firstAsset(t, f)

	cases := []struct {
		name, method, path string
		wantCode           int
		noStore            bool
	}{
		{"index", "GET", "/dashboard/", 200, true},
		{"spa fallback", "GET", "/dashboard/holds/abc", 200, true},
		{"asset", "GET", asset, 200, false},
		{"missing asset", "GET", "/dashboard/assets/missing.js", 404, false},
		{"api 200 error-free route", "GET", "/api/session", 401, true},
		{"api 404", "GET", "/api/nope", 404, true},
		{"api 405", "PUT", "/api/session", 405, true},
		{"dashboard redirect", "GET", "/dashboard", http.StatusTemporaryRedirect, false},
		{"dashboard bad method", "POST", "/dashboard/", 405, false},
	}
	for _, c := range cases {
		rr := f.do(c.method, c.path, "")
		if rr.Code != c.wantCode {
			t.Errorf("%s: status %d, want %d", c.name, rr.Code, c.wantCode)
		}
		for k, want := range securityHeaderWant {
			if got := rr.Header().Get(k); got != want {
				t.Errorf("%s: %s = %q, want %q", c.name, k, got, want)
			}
		}
		if c.noStore && rr.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", c.name, rr.Header().Get("Cache-Control"))
		}
	}

	// A real API 200 (login) also carries them and is no-store.
	secret, _ := f.token("rita", nil, auth.ScopeReview)
	rr := f.do("POST", "/api/session", loginBody(secret), jsonCT, withOrigin("http://"+testHost))
	if rr.Code != 200 || rr.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("login: %d, Cache-Control %q", rr.Code, rr.Header().Get("Cache-Control"))
	}
	for k, want := range securityHeaderWant {
		if got := rr.Header().Get(k); got != want {
			t.Errorf("login: %s = %q, want %q", k, got, want)
		}
	}
	// Assets may be cached, immutably.
	if cc := f.do("GET", asset, "").Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Errorf("asset Cache-Control = %q, want immutable", cc)
	}
}

func firstAsset(t *testing.T, f *fixture) string {
	t.Helper()
	m := regexp.MustCompile(`/dashboard/assets/[^"]+\.js`).FindString(string(f.srv.index))
	if m == "" {
		t.Fatal("no script asset referenced from index.html")
	}
	return m
}

func TestAPIErrorsAreJSON(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{})
	rr := f.do("GET", "/api/nope?secret=sqg_leak", "")
	if rr.Code != 404 || !strings.HasPrefix(rr.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("unknown route = %d %q", rr.Code, rr.Header().Get("Content-Type"))
	}
	if strings.Contains(rr.Body.String(), "sqg_leak") || errorOf(t, rr) == "" {
		t.Errorf("body echoes the query or has no error: %q", rr.Body)
	}
	rr = f.do("PATCH", "/api/session", "")
	if rr.Code != 405 || errorOf(t, rr) == "" || rr.Header().Get("Allow") != "DELETE, GET, POST" {
		t.Errorf("wrong method = %d allow=%q body=%q", rr.Code, rr.Header().Get("Allow"), rr.Body)
	}
}

func TestSPA(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{})

	index := f.do("GET", "/dashboard/", "")
	if index.Code != 200 || !strings.HasPrefix(index.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("index = %d %q", index.Code, index.Header().Get("Content-Type"))
	}
	for _, p := range []string{"/dashboard/holds/abc", "/dashboard/audit", "/dashboard/index.html", "/dashboard/assets"} {
		rr := f.do("GET", p, "")
		if rr.Code != 200 || rr.Body.String() != index.Body.String() {
			t.Errorf("%s = %d, want index.html", p, rr.Code)
		}
	}

	if rr := f.do("GET", "/dashboard/assets/missing.js", ""); rr.Code != 404 {
		t.Errorf("missing asset = %d, want 404", rr.Code)
	}
	if rr := f.do("GET", "/dashboard/assets/", ""); rr.Code != 404 {
		t.Errorf("assets dir = %d, want 404", rr.Code)
	}
	if rr := f.do("GET", "/dashboard/assets/../index.html", ""); rr.Code == 200 && rr.Header().Get("Content-Type") == "" {
		t.Error("traversal produced an untyped 200")
	}

	js := f.do("GET", firstAsset(t, f), "")
	if js.Code != 200 || js.Header().Get("Content-Type") != "text/javascript; charset=utf-8" || js.Body.Len() == 0 {
		t.Errorf("js asset = %d %q", js.Code, js.Header().Get("Content-Type"))
	}
	css := regexp.MustCompile(`/dashboard/assets/[^"]+\.css`).FindString(index.Body.String())
	if rr := f.do("GET", css, ""); rr.Code != 200 || rr.Header().Get("Content-Type") != "text/css; charset=utf-8" {
		t.Errorf("css asset = %d %q", rr.Code, rr.Header().Get("Content-Type"))
	}
	if rr := f.do("GET", "/dashboard/favicon.svg", ""); rr.Code != 200 || rr.Header().Get("Content-Type") != "image/svg+xml" {
		t.Errorf("favicon = %d %q", rr.Code, rr.Header().Get("Content-Type"))
	}
	if rr := f.do("HEAD", "/dashboard/", ""); rr.Code != 200 || rr.Body.Len() != 0 {
		t.Errorf("HEAD = %d with %d body bytes", rr.Code, rr.Body.Len())
	}

	// The CSP forbids inline script, so the page must not need any.
	for _, m := range regexp.MustCompile(`(?is)<script\b[^>]*>`).FindAllString(index.Body.String(), -1) {
		if !strings.Contains(strings.ToLower(m), "src=") {
			t.Errorf("inline <script> in index.html: %s", m)
		}
	}
}

func TestTokenNeverLeaks(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{})
	revSecret, _ := f.token("rita", nil, auth.ScopeReview)
	pushSecret, _ := f.token("pat", nil, auth.ScopePush)
	bogus := auth.TokenPrefix + strings.Repeat("B", 43)
	origin := withOrigin("http://" + testHost)

	var bodies []string
	for _, s := range []string{revSecret, pushSecret, bogus, "sqg_short"} {
		bodies = append(bodies, f.do("POST", "/api/session", loginBody(s), jsonCT, origin).Body.String())
		bodies = append(bodies, f.do("POST", "/api/session", loginBody(s), jsonCT).Body.String())          // no origin
		bodies = append(bodies, f.do("POST", "/api/session?token="+s, loginBody(s), origin).Body.String()) // 415
	}
	cookie, csrf := f.login(revSecret)
	bodies = append(bodies,
		f.do("GET", "/api/session", "", withCookie(cookie)).Body.String(),
		f.do("POST", "/api/test/echo", loginBody(revSecret), withCookie(cookie), origin).Body.String(),
		f.do("POST", "/api/nope", loginBody(revSecret), withCookie(cookie), origin, withCSRF(csrf)).Body.String(),
	)

	all := strings.Join(bodies, "\n") + f.logs.String()
	for _, s := range []string{revSecret, pushSecret, bogus} {
		for _, frag := range []string{s, s[len(auth.TokenPrefix) : len(auth.TokenPrefix)+12]} {
			if strings.Contains(all, frag) {
				t.Errorf("token material %q... appears in a response or log", frag[:8])
			}
		}
	}
	logs := f.logs.String()
	for _, want := range []string{"dashboard login", "user=rita", "token_id=", "client_ip=", "reason=missing_review_scope", "reason=invalid_token", "reason=bad_origin"} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %q:\n%s", want, logs)
		}
	}
}

func TestNewValidatesOptions(t *testing.T) {
	if _, err := New(Options{Config: config.DashboardConfig{SessionTTL: time.Hour}}); err == nil {
		t.Error("New without Auth succeeded")
	}
	f := newFixture(t, config.DashboardConfig{})
	if _, err := New(Options{Auth: f.db}); err == nil {
		t.Error("New with zero session TTL succeeded")
	}
}
