package dashboard

import (
	"context"
	"database/sql"
	"net/http"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
)

// userToken creates a user with one review-scoped token that expires after
// ttl (0 means never) and returns the secret and the stored token record.
func (f *fixture) userToken(username string, ttl time.Duration) (string, auth.Token) {
	f.t.Helper()
	ctx := context.Background()
	u, err := f.db.CreateUser(ctx, auth.User{Username: username})
	if err != nil {
		f.t.Fatalf("CreateUser: %v", err)
	}
	secret, tok, err := auth.NewToken(u.ID, "test", []auth.Scope{auth.ScopeReview}, ttl)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.db.CreateToken(ctx, tok); err != nil {
		f.t.Fatalf("CreateToken: %v", err)
	}
	return secret, tok
}

// rawExec runs one write against the store's SQLite file through a second
// connection. The store exposes no setter for a user's disabled flag or a
// token's expiry, so the tests make these state changes the way an operator's
// database edit would. It asserts that exactly one row changed.
func (f *fixture) rawExec(query string, args ...any) {
	f.t.Helper()
	raw, err := sql.Open("sqlite", f.path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		f.t.Fatalf("open raw connection: %v", err)
	}
	defer raw.Close()
	res, err := raw.ExecContext(context.Background(), query, args...)
	if err != nil {
		f.t.Fatalf("%s: %v", query, err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		f.t.Fatalf("%s: %d rows changed, want 1", query, n)
	}
}

// setUserDisabled flips the users.disabled column directly.
func (f *fixture) setUserDisabled(userID string) {
	f.t.Helper()
	f.rawExec(`UPDATE users SET disabled = 1 WHERE id = ?`, userID)
}

// expireToken moves a token's stored expires_at into the past. The store
// checks expiry against the wall clock (lookupIdentity calls time.Now), not
// the fixture's clock, so rather than waiting for a real lifetime to pass the
// test rewrites the stored timestamp, in the same RFC3339Nano UTC form the
// store writes (store.nullTime).
func (f *fixture) expireToken(tokenID string) {
	f.t.Helper()
	past := time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano)
	f.rawExec(`UPDATE tokens SET expires_at = ? WHERE id = ?`, past, tokenID)
}

func TestSessionEndsWhenTokenExpiresMidSession(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{})
	// A long lifetime, so the token is valid for the whole setup. The expiry
	// is then moved into the past in the store (see expireToken) instead of
	// waiting for a real short lifetime, which would make this test depend on
	// wall-clock timing under load.
	secret, tok := f.userToken("rita", time.Hour)
	otherSecret, _ := f.token("ada", nil, auth.ScopeReview)

	cookie, _ := f.login(secret)
	otherCookie, _ := f.login(otherSecret)
	for name, c := range map[string]*http.Cookie{"expiring": cookie, "other": otherCookie} {
		if rr := f.do("GET", "/api/test/echo", "", withCookie(c)); rr.Code != http.StatusOK {
			t.Fatalf("%s session before expiry = %d, want 200: %s", name, rr.Code, rr.Body)
		}
	}

	f.expireToken(tok.ID)

	rr := f.do("GET", "/api/test/echo", "", withCookie(cookie))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("after token expiry = %d, want 401: %s", rr.Code, rr.Body)
	}
	if got := errorOf(t, rr); got != "session is no longer valid; log in again" {
		t.Errorf("error = %q", got)
	}
	cleared := rr.Result().Cookies()
	if len(cleared) != 1 || cleared[0].Name != cookieNamePlain || cleared[0].MaxAge >= 0 || !cleared[0].HttpOnly {
		t.Errorf("session cookie not cleared on expiry: %+v", cleared)
	}
	if _, ok := f.srv.sessions.get(cookie.Value, f.now()); ok {
		t.Error("expired-token session was not destroyed")
	}

	if rr := f.do("GET", "/api/test/echo", "", withCookie(otherCookie)); rr.Code != http.StatusOK {
		t.Errorf("unrelated session after expiry = %d, want 200: %s", rr.Code, rr.Body)
	}
}

func TestSessionEndsWhenUserDisabledMidSession(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{})
	secret, tok := f.userToken("rita", 0)
	otherSecret, _ := f.token("ada", nil, auth.ScopeReview)

	cookie, _ := f.login(secret)
	otherCookie, _ := f.login(otherSecret)
	if rr := f.do("GET", "/api/test/echo", "", withCookie(cookie)); rr.Code != http.StatusOK {
		t.Fatalf("before disable = %d, want 200: %s", rr.Code, rr.Body)
	}

	f.setUserDisabled(tok.UserID)

	rr := f.do("GET", "/api/test/echo", "", withCookie(cookie))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("after user disabled = %d, want 401: %s", rr.Code, rr.Body)
	}
	if got := errorOf(t, rr); got != "session is no longer valid; log in again" {
		t.Errorf("error = %q", got)
	}
	cleared := rr.Result().Cookies()
	if len(cleared) != 1 || cleared[0].Name != cookieNamePlain || cleared[0].MaxAge >= 0 || !cleared[0].HttpOnly {
		t.Errorf("session cookie not cleared on disable: %+v", cleared)
	}
	if _, ok := f.srv.sessions.get(cookie.Value, f.now()); ok {
		t.Error("disabled user's session was not destroyed")
	}

	if rr := f.do("GET", "/api/test/echo", "", withCookie(otherCookie)); rr.Code != http.StatusOK {
		t.Errorf("unrelated session after disable = %d, want 200: %s", rr.Code, rr.Body)
	}
}
