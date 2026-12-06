package e2e

// End-to-end: a reviewer's dashboard session ends when the token behind it is
// revoked from the CLI. The real `gateway serve` runs the dashboard; the
// revocation is a separate `gateway token -revoke` process against the same
// config and database. The session cookie is replayed by hand after the
// revocation, so the test sees exactly what a stolen or stale cookie would get.

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

var issuedTokenID = regexp.MustCompile(`(?m)^token ([0-9a-f]+) issued for`)

// revIssueReviewToken issues a review-scoped token for user and returns its
// secret and id (the CLI prints the id on issue).
func revIssueReviewToken(t *testing.T, f *ServeFixture, user, name string) (secret, id string) {
	t.Helper()
	out := f.cli(t, "token", "-user", user, "-issue", name, "-scopes", "review")
	m := issuedTokenID.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no token id in `gateway token -issue` output")
	}
	sec := tokenLine.FindStringSubmatch(out)
	if sec == nil {
		t.Fatalf("no token secret in `gateway token -issue` output (not shown: it may hold a secret)")
	}
	return sec[1], m[1]
}

// revLogin logs in with the given review token, as the browser does, and
// returns a session whose cookie jar holds the dashboard cookie.
func revLogin(t *testing.T, f *ServeFixture, secret string) *Session {
	t.Helper()
	s := f.NewSession(t)
	r := s.Send(t, Request{Method: "POST", Path: "/api/session", JSON: map[string]string{"token": secret}})
	if r.Status != http.StatusOK {
		t.Fatalf("login: status %d: %s", r.Status, r.Body)
	}
	return s
}

// revSessionCookie returns the dashboard cookie value held by a session's jar.
func revSessionCookie(t *testing.T, s *Session) string {
	t.Helper()
	u := mustParseURL(t, s.f.BaseURL)
	for _, c := range s.Client.Jar.Cookies(u) {
		if c.Name == cookieNameE2E {
			return c.Value
		}
	}
	t.Fatalf("no %s cookie in the session jar", cookieNameE2E)
	return ""
}

const cookieNameE2E = "sqg_dashboard"

func TestDashboardSessionEndsOnTokenRevocation(t *testing.T) {
	f := newServeFixture(t)

	secretA, idA := revIssueReviewToken(t, f, "bob", "revoke-a")
	secretB, _ := revIssueReviewToken(t, f, "bob", "revoke-b")

	sessA := revLogin(t, f, secretA)
	sessB := revLogin(t, f, secretB)
	cookieA := revSessionCookie(t, sessA)

	for name, s := range map[string]*Session{"A": sessA, "B": sessB} {
		if r := s.Send(t, Request{Method: "GET", Path: "/api/holds"}); r.Status != http.StatusOK {
			t.Fatalf("session %s before revoke = %d, want 200: %s", name, r.Status, r.Body)
		}
	}

	// Revoke A in a separate process, against the same config and database.
	out := f.cli(t, "token", "-user", "bob", "-revoke", idA)
	if !strings.Contains(out, "revoked token "+idA) {
		t.Fatalf("revoke output = %q", out)
	}

	// Replay A's cookie without the jar, so nothing but the explicit header is
	// sent. The first request after revocation must be refused.
	replayA := func() *Response {
		return sessA.Send(t, Request{
			Method:    "GET",
			Path:      "/api/holds",
			NoCookies: true,
			Header:    map[string]string{"Cookie": cookieNameE2E + "=" + cookieA},
		})
	}
	r := replayA()
	if r.Status != http.StatusUnauthorized {
		t.Fatalf("revoked session = %d, want 401: %s", r.Status, r.Body)
	}
	if !strings.Contains(string(r.Body), "session is no longer valid") {
		t.Errorf("401 body = %s, want the no-longer-valid message", r.Body)
	}
	cleared := (&http.Response{Header: r.Header}).Cookies()
	if len(cleared) != 1 || cleared[0].Name != cookieNameE2E || cleared[0].MaxAge >= 0 || cleared[0].Value != "" {
		t.Errorf("session cookie not cleared on revoked session: %+v", cleared)
	}

	// The server-side session is gone, so the old cookie stays refused.
	if r := replayA(); r.Status != http.StatusUnauthorized {
		t.Errorf("old cookie after clear = %d, want 401: %s", r.Status, r.Body)
	}

	// The other reviewer's session is untouched.
	if r := sessB.Send(t, Request{Method: "GET", Path: "/api/holds"}); r.Status != http.StatusOK {
		t.Errorf("unrelated session after revoke = %d, want 200: %s", r.Status, r.Body)
	}
}

// mustParseURL parses a base URL for cookie-jar lookups.
func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}
