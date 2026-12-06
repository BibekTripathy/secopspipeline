package githttp

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/authlimit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
)

// idPushes records the identity each push arrived with.
type idPushes struct {
	fakePushes
	ids   []auth.Identity
	repos []string
}

func (p *idPushes) Receive(ctx context.Context, id auth.Identity, repo string, body io.Reader, w io.Writer) error {
	p.ids = append(p.ids, id)
	p.repos = append(p.repos, repo)
	return p.fakePushes.Receive(ctx, id, repo, body, w)
}

const (
	demoRepoPath  = "/demo/play.git"
	otherRepoPath = "/acme/api.git"
)

// demoServer serves the demo repo demo/play and the normal repo acme/api, with
// a resolver that hashes visitors the way demo mode does (a stand-in hash, not
// the real salted one). The returned handler is the resolver-wrapped server.
func demoServer(t *testing.T) (*Server, http.Handler, *idPushes) {
	t.Helper()
	pushes := &idPushes{}
	s := &Server{
		Auth: fakeAuth{token: "sqg_good", id: auth.Identity{
			User:   auth.User{ID: "u-dev", Username: "dev"},
			Scopes: []auth.Scope{auth.ScopePush},
		}},
		Pushes: pushes,
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Repos:  func(name string) bool { return name == "demo/play" || name == "acme/api" },
		Demo: &DemoAccess{
			IsDemoRepo: func(repo string) bool { return repo == "demo/play" },
			Anonymous: func(r *http.Request) auth.Identity {
				return auth.Identity{
					User:   auth.User{ID: "u-visitor", Username: clientip.From(r).Visitor},
					Scopes: []auth.Scope{auth.ScopePush},
					Repos:  []string{"demo/play"},
				}
			},
		},
	}
	res, err := clientip.New(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	res.SetAnonymiser(func(a netip.Addr) string { return "demo-visitor:h" + authlimit.Key(a) })
	return s, res.Wrap(s), pushes
}

func doReq(h http.Handler, method, path, remote, token string, body io.Reader) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, body)
	req.RemoteAddr = remote
	if token != "" {
		req.SetBasicAuth("token", token)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

const (
	visA = "203.0.113.5:1111"
	visB = "203.0.113.6:2222"
)

func TestAnonymousAdvertiseAndReceiveToDemoRepoUseAnonymousIdentity(t *testing.T) {
	_, h, pushes := demoServer(t)

	rr := doReq(h, http.MethodGet, demoRepoPath+"/info/refs?service=git-receive-pack", visA, "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("anonymous info/refs = %d, want 200", rr.Code)
	}
	if pushes.advertised != "demo/play" {
		t.Errorf("advertised %q", pushes.advertised)
	}

	rr = doReq(h, http.MethodPost, demoRepoPath+"/git-receive-pack", visA, "", strings.NewReader("pack"))
	if rr.Code != http.StatusOK {
		t.Fatalf("anonymous receive-pack = %d, want 200: %s", rr.Code, rr.Body)
	}
	if len(pushes.ids) != 1 {
		t.Fatalf("Receive called %d times", len(pushes.ids))
	}
	id := pushes.ids[0]
	if id.User.ID != "u-visitor" || id.User.Username != "demo-visitor:h203.0.113.5" || id.TokenID != "" {
		t.Errorf("identity = %+v, want the reserved user named by the hashed visitor, no token", id)
	}
	if !id.HasScope(auth.ScopePush) {
		t.Error("anonymous identity lacks the push scope")
	}
}

func TestEmptyPasswordCountsAsNoCredentials(t *testing.T) {
	_, h, _ := demoServer(t)
	req := httptest.NewRequest(http.MethodGet, demoRepoPath+"/info/refs?service=git-receive-pack", nil)
	req.RemoteAddr = visA
	req.SetBasicAuth("someone", "") // git sends this for http://someone@host/
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("empty password to a demo repo = %d, want 200", rr.Code)
	}
}

func TestAnonymousToNonDemoRepoGetsTheUsual401(t *testing.T) {
	_, h, pushes := demoServer(t)
	rr := doReq(h, http.MethodGet, otherRepoPath+"/info/refs?service=git-receive-pack", visA, "", nil)

	// Byte for byte what a server with no demo support answers.
	plain, _ := testServer(t)
	want := httptest.NewRecorder()
	plain.ServeHTTP(want, httptest.NewRequest(http.MethodGet, otherRepoPath+"/info/refs?service=git-receive-pack", nil))

	if rr.Code != http.StatusUnauthorized || rr.Body.String() != want.Body.String() ||
		rr.Header().Get("WWW-Authenticate") != want.Header().Get("WWW-Authenticate") ||
		rr.Header().Get("WWW-Authenticate") != `Basic realm="commit quarantine gateway"` {
		t.Errorf("got %d %q %q; want the plain 401 challenge %q %q", rr.Code, rr.Body.String(),
			rr.Header().Get("WWW-Authenticate"), want.Body.String(), want.Header().Get("WWW-Authenticate"))
	}
	// An unconfigured repo is not distinguishable either: still 401.
	rr = doReq(h, http.MethodGet, "/nope/none.git/info/refs?service=git-receive-pack", visA, "", nil)
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("unknown repo without credentials = %d, want 401", rr.Code)
	}
	rr = doReq(h, http.MethodPost, otherRepoPath+"/git-receive-pack", visA, "", strings.NewReader("x"))
	if rr.Code != http.StatusUnauthorized || pushes.calls != 0 || len(pushes.ids) != 0 {
		t.Errorf("anonymous push to a non-demo repo = %d (calls %d)", rr.Code, pushes.calls)
	}
}

func TestNilDemoKeepsEveryAnonymousRequest401(t *testing.T) {
	s, h, pushes := demoServer(t)
	s.Demo = nil
	for _, p := range []string{demoRepoPath, otherRepoPath} {
		rr := doReq(h, http.MethodGet, p+"/info/refs?service=git-receive-pack", visA, "", nil)
		if rr.Code != http.StatusUnauthorized || rr.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("%s: anonymous with Demo == nil = %d, want 401 with a challenge", p, rr.Code)
		}
		rr = doReq(h, http.MethodPost, p+"/git-receive-pack", visA, "", strings.NewReader("x"))
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("%s: anonymous push with Demo == nil = %d, want 401", p, rr.Code)
		}
	}
	if len(pushes.ids) != 0 {
		t.Error("a push reached the handler")
	}
}

func TestCredentialsToDemoRepoAreAuthenticatedAsToday(t *testing.T) {
	_, h, pushes := demoServer(t)
	rr := doReq(h, http.MethodGet, demoRepoPath+"/info/refs?service=git-receive-pack", visA, "sqg_wrong", nil)
	if rr.Code != http.StatusUnauthorized || rr.Header().Get("WWW-Authenticate") == "" {
		t.Errorf("bad token to a demo repo = %d, want 401 (not anonymous)", rr.Code)
	}
	rr = doReq(h, http.MethodPost, demoRepoPath+"/git-receive-pack", visA, "sqg_good", strings.NewReader("x"))
	if rr.Code != http.StatusOK || len(pushes.ids) != 1 || pushes.ids[0].User.Username != "dev" {
		t.Errorf("good token to a demo repo = %d identities %+v, want the token's own identity", rr.Code, pushes.ids)
	}
}

func TestDemoMaxBodyBytesApplies(t *testing.T) {
	s, h, pushes := demoServer(t)
	s.MaxBodyBytes = 1 << 20
	s.Demo.MaxBodyBytes = 16

	big := strings.Repeat("x", 100)
	for _, tok := range []string{"", "sqg_good"} {
		rr := doReq(h, http.MethodPost, demoRepoPath+"/git-receive-pack", visA, tok, strings.NewReader(big))
		if rr.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("token %q: oversize push to a demo repo = %d, want 413", tok, rr.Code)
		}
		if !strings.Contains(rr.Body.String(), "16-byte limit") {
			t.Errorf("token %q: 413 body %q does not name the demo limit", tok, rr.Body)
		}
	}
	// Chunked (unknown length) bodies are cut off too.
	req := httptest.NewRequest(http.MethodPost, demoRepoPath+"/git-receive-pack", io.NopCloser(strings.NewReader(big)))
	req.ContentLength = -1
	req.RemoteAddr = visA
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("chunked oversize = %d, want 413", rr.Code)
	}
	if len(pushes.ids) != 0 && pushes.bytesRead > 16 {
		t.Errorf("read %d bytes past the demo cap", pushes.bytesRead)
	}
	// The same body to a non-demo repo uses the normal cap.
	if rr := doReq(h, http.MethodPost, otherRepoPath+"/git-receive-pack", visA, "sqg_good", strings.NewReader(big)); rr.Code != http.StatusOK {
		t.Errorf("same body to a non-demo repo = %d, want 200", rr.Code)
	}
	// Under the cap is fine.
	if rr := doReq(h, http.MethodPost, demoRepoPath+"/git-receive-pack", visA, "", strings.NewReader("small")); rr.Code != http.StatusOK {
		t.Errorf("small anonymous push = %d, want 200", rr.Code)
	}
}

func TestPerVisitorPushLimiter(t *testing.T) {
	s, h, _ := demoServer(t)
	s.Demo.PushesPerMinute = 2
	s.Demo.PushBurst = 2
	clock := time.Unix(1_000_000, 0)
	s.now = func() time.Time { return clock }

	push := func(remote string) *httptest.ResponseRecorder {
		return doReq(h, http.MethodPost, demoRepoPath+"/git-receive-pack", remote, "", strings.NewReader("x"))
	}
	for i := 0; i < 2; i++ {
		if rr := push(visA); rr.Code != http.StatusOK {
			t.Fatalf("push %d = %d, want 200", i+1, rr.Code)
		}
	}
	rr := push(visA)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("third push = %d, want 429", rr.Code)
	}
	if got := rr.Header().Get("Retry-After"); got != "30" {
		t.Errorf("Retry-After = %q, want 30", got)
	}
	// A different visitor is independent.
	if rr := push(visB); rr.Code != http.StatusOK {
		t.Errorf("other visitor = %d, want 200", rr.Code)
	}
	// Reading refs is not a push and is never limited.
	if rr := doReq(h, http.MethodGet, demoRepoPath+"/info/refs?service=git-receive-pack", visA, "", nil); rr.Code != http.StatusOK {
		t.Errorf("info/refs while limited = %d, want 200", rr.Code)
	}
	// A reset forgets everyone.
	s.ResetDemoLimits()
	for i := 0; i < 2; i++ {
		if rr := push(visA); rr.Code != http.StatusOK {
			t.Errorf("push %d after ResetDemoLimits = %d, want 200", i+1, rr.Code)
		}
	}
	if rr := push(visA); rr.Code != http.StatusTooManyRequests {
		t.Errorf("limiter did not apply again after the reset: %d", rr.Code)
	}
	// Token holders are not subject to the anonymous limiter.
	for i := 0; i < 5; i++ {
		if rr := doReq(h, http.MethodPost, demoRepoPath+"/git-receive-pack", visA, "sqg_good", strings.NewReader("x")); rr.Code != http.StatusOK {
			t.Fatalf("token push %d = %d, want 200", i+1, rr.Code)
		}
	}
}

func TestResetDemoLimitsWithoutDemoIsHarmless(t *testing.T) {
	s, _ := testServer(t)
	s.ResetDemoLimits() // must not panic with Demo == nil
}

func TestAnonymousRequestsDoNotTouchTheAuthLimiter(t *testing.T) {
	s, h, _ := demoServer(t)
	clk := &testClock{t: time.Unix(2_000_000, 0)}
	lim, err := authlimit.New(authlimit.Config{
		FreeAttempts: 1, BaseDelay: time.Second, MaxDelay: time.Minute,
		ForgetAfter: time.Hour, MaxTracked: 100,
	}, authlimit.WithClock(clk.now))
	if err != nil {
		t.Fatal(err)
	}
	s.AuthLimit = lim
	for i := 0; i < 30; i++ {
		if rr := doReq(h, http.MethodGet, demoRepoPath+"/info/refs?service=git-receive-pack", visA, "", nil); rr.Code != http.StatusOK {
			t.Fatalf("anonymous request %d = %d, want 200", i+1, rr.Code)
		}
	}
	// The same address still has its free attempt: a first bad token is a
	// plain 401, and only the second is limited.
	if rr := doReq(h, http.MethodGet, demoRepoPath+"/info/refs?service=git-receive-pack", visA, "sqg_wrong", nil); rr.Code != http.StatusUnauthorized {
		t.Errorf("first bad token = %d, want 401", rr.Code)
	}
	if rr := doReq(h, http.MethodGet, demoRepoPath+"/info/refs?service=git-receive-pack", visA, "sqg_wrong", nil); rr.Code != http.StatusTooManyRequests {
		t.Errorf("second bad token = %d, want 429", rr.Code)
	}
}

func TestAuthLimiterKeyIsTheVisitorWhenSet(t *testing.T) {
	// Two peers that hash to the same visitor share one failure budget; the
	// same peers without an anonymiser are independent. Normal mode is the
	// second case and is unchanged.
	build := func(anon func(netip.Addr) string) http.Handler {
		s, _ := testServer(t)
		clk := &testClock{t: time.Unix(2_000_000, 0)}
		lim, err := authlimit.New(authlimit.Config{
			FreeAttempts: 1, BaseDelay: time.Second, MaxDelay: time.Minute,
			ForgetAfter: time.Hour, MaxTracked: 100,
		}, authlimit.WithClock(clk.now))
		if err != nil {
			t.Fatal(err)
		}
		s.AuthLimit = lim
		res, err := clientip.New(nil, "")
		if err != nil {
			t.Fatal(err)
		}
		if anon != nil {
			res.SetAnonymiser(anon)
		}
		return res.Wrap(s)
	}
	bad := func(h http.Handler, remote string) int {
		return gitReq(h, remote, "sqg_bad", nil).Code
	}

	same := build(func(netip.Addr) string { return "demo-visitor:same" })
	if bad(same, peerA) != http.StatusUnauthorized || bad(same, "198.51.100.9:1") != http.StatusTooManyRequests {
		t.Error("with a visitor set, two addresses must share the visitor's limiter key")
	}
	plain := build(nil)
	if bad(plain, peerA) != http.StatusUnauthorized || bad(plain, "198.51.100.9:1") != http.StatusUnauthorized {
		t.Error("without a visitor the key must stay the client address")
	}
}

func TestLimitKeyUsedForVisitorLimiterWithoutResolver(t *testing.T) {
	// A direct (unwrapped) server falls back to the address key; two
	// addresses are still independent.
	s, _, _ := demoServer(t)
	s.Demo.PushesPerMinute = 1
	s.Demo.PushBurst = 1
	push := func(remote string) int {
		return doReq(s, http.MethodPost, demoRepoPath+"/git-receive-pack", remote, "", strings.NewReader("x")).Code
	}
	if push(visA) != 200 || push(visA) != 429 || push(visB) != 200 {
		t.Error("per-visitor limiter must key on LimitKey")
	}
}
