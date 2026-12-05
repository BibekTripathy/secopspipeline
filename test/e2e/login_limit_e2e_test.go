package e2e

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// TestDashboardLoginRateLimited drives the real binary: after free_attempts
// (default 5) bad logins from one address, the next login is a 429 with a
// Retry-After header, and the token is never logged.
func TestDashboardLoginRateLimited(t *testing.T) {
	f := newServeFixture(t)
	s := f.NewSession(t)
	const bad = "sqg_LoginLimitE2ENeverLogged000000000000000000"

	for i := 1; i <= 5; i++ {
		r := s.Send(t, Request{Method: "POST", Path: "/api/session", JSON: map[string]string{"token": bad}, NoCookies: true})
		if r.Status != http.StatusUnauthorized {
			t.Fatalf("failure %d: status %d, want 401: %s", i, r.Status, r.Body)
		}
	}
	r := s.Send(t, Request{Method: "POST", Path: "/api/session", JSON: map[string]string{"token": bad}, NoCookies: true})
	if r.Status != http.StatusTooManyRequests {
		t.Fatalf("sixth login: status %d, want 429: %s", r.Status, r.Body)
	}
	secs, err := strconv.Atoi(r.Header.Get("Retry-After"))
	if err != nil || secs < 1 {
		t.Errorf("Retry-After = %q, want a positive integer", r.Header.Get("Retry-After"))
	}
	if !strings.Contains(string(r.Body), `"code":"rate_limited"`) {
		t.Errorf("429 body = %s, want code rate_limited", r.Body)
	}
	// A valid token is refused too while the address is locked out.
	if r := s.Send(t, Request{Method: "POST", Path: "/api/session", JSON: map[string]string{"token": f.ReviewToken}, NoCookies: true}); r.Status != http.StatusTooManyRequests {
		t.Errorf("valid token during lockout: status %d, want 429", r.Status)
	}
	if strings.Contains(f.Logs(), bad) {
		t.Error("serve logs contain the presented token")
	}
}
