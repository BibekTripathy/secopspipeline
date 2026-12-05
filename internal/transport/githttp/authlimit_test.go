package githttp

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/authlimit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
	"github.com/BibekTripathy/SecOpsPipeline/internal/metrics"
)

const refsPath = "/acme/api.git/info/refs?service=git-receive-pack"

type testClock struct{ t time.Time }

func (c *testClock) now() time.Time          { return c.t }
func (c *testClock) advance(d time.Duration) { c.t = c.t.Add(d) }

// limitedServer is testServer with a git auth limiter (3 free failures, 1s
// base delay), a fake clock, a metrics registry and a captured log.
func limitedServer(t *testing.T) (*Server, *testClock, *bytes.Buffer) {
	t.Helper()
	s, _ := testServer(t)
	clk := &testClock{t: time.Unix(2_000_000, 0)}
	lim, err := authlimit.New(authlimit.Config{
		FreeAttempts: 3, BaseDelay: time.Second, MaxDelay: time.Minute,
		ForgetAfter: time.Hour, MaxTracked: 100,
	}, authlimit.WithClock(clk.now))
	if err != nil {
		t.Fatal(err)
	}
	s.AuthLimit = lim
	s.Metrics = metrics.New()
	var buf bytes.Buffer
	s.Log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return s, clk, &buf
}

// gitReq sends one info/refs request from remote. token "" sends no credentials.
func gitReq(h http.Handler, remote, token string, hdrs map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, refsPath, nil)
	req.RemoteAddr = remote
	if token != "" {
		req.SetBasicAuth("token", token)
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

const peerA = "203.0.113.5:1111"

func TestAuthLimitLocksOutAndRecovers(t *testing.T) {
	s, clk, _ := limitedServer(t)
	for i := 1; i <= 3; i++ {
		if rr := gitReq(s, peerA, "sqg_bad", nil); rr.Code != http.StatusUnauthorized {
			t.Fatalf("bad token %d: code %d, want 401", i, rr.Code)
		}
	}
	rr := gitReq(s, peerA, "sqg_bad", nil)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("4th request: code %d, want 429", rr.Code)
	}
	if got := rr.Header().Get("Retry-After"); got != "1" {
		t.Errorf("Retry-After = %q, want 1", got)
	}
	if want := "too many failed authentication attempts; try again later"; !strings.Contains(rr.Body.String(), want) {
		t.Errorf("body = %q, want it to contain %q", rr.Body.String(), want)
	}
	// A valid token is refused too while locked out.
	if rr := gitReq(s, peerA, "sqg_good", nil); rr.Code != http.StatusTooManyRequests {
		t.Errorf("valid token during lockout: code %d, want 429", rr.Code)
	}
	clk.advance(2 * time.Second)
	if rr := gitReq(s, peerA, "sqg_good", nil); rr.Code != http.StatusOK {
		t.Errorf("valid token after lockout: code %d, want 200", rr.Code)
	}
}

func TestAuthLimitNoCredentialsNeverCharged(t *testing.T) {
	s, _, _ := limitedServer(t)
	for i := 0; i < 50; i++ {
		rr := gitReq(s, peerA, "", nil)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("request %d: code %d, want 401", i, rr.Code)
		}
		if rr.Header().Get("WWW-Authenticate") == "" {
			t.Fatalf("request %d: missing WWW-Authenticate", i)
		}
	}
	// The address still has all its free attempts.
	for i := 1; i <= 3; i++ {
		if rr := gitReq(s, peerA, "sqg_bad", nil); rr.Code != http.StatusUnauthorized {
			t.Fatalf("bad token %d: code %d, want 401", i, rr.Code)
		}
	}
}

func TestAuthLimitOtherAddressUnaffected(t *testing.T) {
	s, _, _ := limitedServer(t)
	for i := 0; i < 4; i++ {
		gitReq(s, peerA, "sqg_bad", nil)
	}
	if rr := gitReq(s, peerA, "sqg_good", nil); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("locked address: code %d, want 429", rr.Code)
	}
	if rr := gitReq(s, "198.51.100.9:2222", "sqg_good", nil); rr.Code != http.StatusOK {
		t.Errorf("other address: code %d, want 200", rr.Code)
	}
}

func TestAuthLimitBehindTrustedProxy(t *testing.T) {
	res, err := clientip.New([]string{"10.0.0.0/8"}, "CF-Connecting-IP")
	if err != nil {
		t.Fatal(err)
	}
	t.Run("distinct forwarded clients get separate buckets", func(t *testing.T) {
		s, _, _ := limitedServer(t)
		h := res.Wrap(s)
		proxy := "10.1.2.3:4000"
		lock := map[string]string{"CF-Connecting-IP": "198.51.100.7"}
		for i := 0; i < 4; i++ {
			gitReq(h, proxy, "sqg_bad", lock)
		}
		if rr := gitReq(h, proxy, "sqg_good", lock); rr.Code != http.StatusTooManyRequests {
			t.Fatalf("locked client: code %d, want 429", rr.Code)
		}
		other := map[string]string{"CF-Connecting-IP": "198.51.100.8"}
		if rr := gitReq(h, proxy, "sqg_good", other); rr.Code != http.StatusOK {
			t.Errorf("different client behind the same proxy: code %d, want 200", rr.Code)
		}
	})
	t.Run("spoofed headers from an untrusted peer stay in the peer's bucket", func(t *testing.T) {
		s, _, _ := limitedServer(t)
		h := res.Wrap(s)
		for i := 0; i < 4; i++ {
			gitReq(h, peerA, "sqg_bad", map[string]string{
				"CF-Connecting-IP": "198.51.100." + string(rune('1'+i)),
				"X-Forwarded-For":  "192.0.2." + string(rune('1'+i)),
			})
		}
		rr := gitReq(h, peerA, "sqg_good", map[string]string{"CF-Connecting-IP": "198.51.100.77"})
		if rr.Code != http.StatusTooManyRequests {
			t.Errorf("spoofing rotated the bucket: code %d, want 429", rr.Code)
		}
	})
}

func TestAuthLimitSuccessRefunds(t *testing.T) {
	s, _, _ := limitedServer(t)
	// Valid requests are refunded, so any number of them is never limited.
	for i := 0; i < 20; i++ {
		if rr := gitReq(s, peerA, "sqg_good", nil); rr.Code != http.StatusOK {
			t.Fatalf("good request %d: code %d, want 200", i, rr.Code)
		}
	}
	// A refund does not forgive earlier failures: two failures, a success,
	// then the third failure still gets 401 and the fourth failure is the
	// one that is refused.
	gitReq(s, peerA, "sqg_bad", nil)
	gitReq(s, peerA, "sqg_bad", nil)
	gitReq(s, peerA, "sqg_good", nil)
	if rr := gitReq(s, peerA, "sqg_bad", nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("third failure: code %d, want 401", rr.Code)
	}
	if rr := gitReq(s, peerA, "sqg_bad", nil); rr.Code != http.StatusTooManyRequests {
		t.Errorf("fourth failure: code %d, want 429 (successes must not buy extra failures)", rr.Code)
	}
}

type faultyAuth struct{}

func (faultyAuth) Authenticate(context.Context, string) (auth.Identity, error) {
	return auth.Identity{}, errors.New("database is down")
}

func TestAuthLimitBackendErrorIsRefunded(t *testing.T) {
	s, _, _ := limitedServer(t)
	s.Auth = faultyAuth{}
	for i := 0; i < 20; i++ {
		if rr := gitReq(s, peerA, "sqg_any", nil); rr.Code != http.StatusUnauthorized {
			t.Fatalf("request %d: code %d, want 401 (never 429 for backend faults)", i, rr.Code)
		}
	}
}

func TestAuthLimitMetric(t *testing.T) {
	s, _, _ := limitedServer(t)
	for i := 0; i < 5; i++ {
		gitReq(s, peerA, "sqg_bad", nil)
	}
	want := `gateway_auth_rate_limited_total{listener="git",scope="ip"} 2`
	if out := s.Metrics.Render(); !strings.Contains(out, want) {
		t.Errorf("metrics lack %q:\n%s", want, out)
	}
}

func TestNilAuthLimitIsUnlimited(t *testing.T) {
	s, _ := testServer(t)
	for i := 0; i < 100; i++ {
		if rr := gitReq(s, peerA, "sqg_bad", nil); rr.Code != http.StatusUnauthorized {
			t.Fatalf("request %d: code %d, want 401", i, rr.Code)
		}
	}
	if rr := gitReq(s, peerA, "sqg_good", nil); rr.Code != http.StatusOK {
		t.Errorf("valid token: code %d, want 200", rr.Code)
	}
}

func TestAuthLimitLogsNeverContainToken(t *testing.T) {
	s, _, buf := limitedServer(t)
	const bad = "sqg_SuperSecretGuess123456"
	for i := 0; i < 6; i++ {
		gitReq(s, peerA, bad, nil)
	}
	out := buf.String()
	for _, want := range []string{"git auth: client locked out", "git auth rate limited"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, bad) || strings.Contains(out, "SuperSecretGuess") {
		t.Errorf("log contains the presented token:\n%s", out)
	}
}
