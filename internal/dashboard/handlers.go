package dashboard

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/authlimit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// maxLoginBody bounds the login request. A PAT is ~47 bytes; 16 KiB is
// generous and stops anyone streaming a huge body into the JSON decoder.
const maxLoginBody = 16 << 10

// Principal is the authenticated reviewer behind a request, as seen by data
// handlers. It carries no secret.
type Principal struct {
	UserID   string
	Username string
	TokenID  string
	Scopes   []auth.Scope
	repos    []string
}

// CanAccess reports whether the reviewer's token may see a repository. Data
// handlers must treat a false answer exactly like "does not exist" (404), so
// repository names do not leak across allowlists.
func (p Principal) CanAccess(repo string) bool {
	return auth.Identity{Repos: p.repos}.CanAccess(repo)
}

type ctxKey struct{}

// PrincipalFrom returns the reviewer attached by the session middleware.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}

// sessionView is the JSON shape of POST and GET /api/session.
type sessionView struct {
	User      string   `json:"user"`
	Scopes    []string `json:"scopes"`
	CSRFToken string   `json:"csrf_token"`
	ExpiresAt string   `json:"expires_at"`
}

func viewOf(s session) sessionView {
	scopes := make([]string, len(s.scopes))
	for i, sc := range s.scopes {
		scopes[i] = string(sc)
	}
	return sessionView{
		User:      s.username,
		Scopes:    scopes,
		CSRFToken: s.csrf,
		ExpiresAt: s.expires.UTC().Format(time.RFC3339),
	}
}

// sameOrigin enforces the Origin check. A browser always sends Origin on
// cross-origin requests and on same-origin POST/DELETE, so a missing header
// means a non-browser client or a stripped request and is refused too.
//
// With dashboard.origin set (a TLS-terminating proxy rewrites scheme and
// host) the header must equal it; otherwise it must equal this request's own
// scheme://host.
func (s *Server) sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	want := s.cfg.Origin
	if want == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		want = scheme + "://" + r.Host
	}
	return strings.EqualFold(origin, want)
}

// login exchanges a PAT for a session. It is exempt from X-CSRF-Token (there
// is no session yet) but still requires a same-origin Origin and a JSON body,
// which keeps a cross-site form from logging a victim in as the attacker.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	start := s.now()
	client := clientip.From(r).LogAttrs()
	if !s.sameOrigin(r) {
		s.log.Warn("dashboard login refused", append([]any{"reason", "bad_origin"}, client...)...)
		writeError(w, http.StatusForbidden, "cross-origin request refused")
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}

	var body struct {
		Token string `json:"token"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "body must be JSON like {\"token\": \"...\"}")
		return
	}
	if body.Token == "" {
		writeError(w, http.StatusBadRequest, "body must be JSON like {\"token\": \"...\"}")
		return
	}

	// Pre-charged: the attempt counts as a failure until Succeeded refunds it.
	key := authlimit.Key(clientip.From(r).Client)
	d := s.limiter.Attempt(key)
	if !d.Allowed {
		s.metrics.ObserveAuthLimited("dashboard", d.Scope)
		if d.GlobalTripped {
			s.log.Warn("dashboard login rate limit tripped", append([]any{"scope", d.Scope,
				"retry_after", d.RetryAfter.String()}, client...)...)
		} else {
			s.log.Debug("dashboard login rate limited", append([]any{"scope", d.Scope,
				"retry_after", d.RetryAfter.String()}, client...)...)
		}
		w.Header().Set("Retry-After", strconv.Itoa(d.RetryAfterSeconds()))
		writeCodedError(w, http.StatusTooManyRequests, "too many sign-in attempts; try again later", codeRateLimited)
		return
	}

	id, err := s.auth.Authenticate(r.Context(), body.Token)
	if err != nil {
		if isTokenRejection(err) {
			s.metrics.ObserveLoginFailure("invalid_token")
			s.log.Warn("dashboard login refused", append([]any{"reason", "invalid_token"}, client...)...)
			s.noteLockout(d, client)
			s.waitFloor(r.Context(), start)
			writeError(w, http.StatusUnauthorized, "invalid, expired or revoked token")
			return
		}
		s.limiter.Succeeded(key) // a backend fault is not the client's failure
		s.log.Error("dashboard login: authentication backend failed", append([]any{"error", err}, client...)...)
		writeError(w, http.StatusInternalServerError, "login is temporarily unavailable")
		return
	}
	// HasScope treats admin as implying every scope.
	if !id.HasScope(auth.ScopeReview) {
		s.metrics.ObserveLoginFailure("missing_scope")
		s.log.Warn("dashboard login refused", append([]any{"reason", "missing_review_scope",
			"user", id.User.Username, "token_id", id.TokenID}, client...)...)
		s.noteLockout(d, client)
		s.waitFloor(r.Context(), start)
		writeError(w, http.StatusForbidden, "this token lacks the review scope")
		return
	}
	s.limiter.Succeeded(key)

	csrf, err := randomString(32)
	if err != nil {
		s.log.Error("dashboard login: random", "error", err)
		writeError(w, http.StatusInternalServerError, "login is temporarily unavailable")
		return
	}
	now := s.now()
	sess := &session{
		tokenID:  id.TokenID,
		userID:   id.User.ID,
		username: id.User.Username,
		scopes:   id.Scopes,
		repos:    id.Repos,
		csrf:     csrf,
		created:  now,
		expires:  now.Add(s.cfg.SessionTTL),
	}
	sid, err := s.sessions.create(sess, now)
	if err != nil {
		s.log.Error("dashboard login: random", "error", err)
		writeError(w, http.StatusInternalServerError, "login is temporarily unavailable")
		return
	}
	// Logging in again replaces the browser's previous session.
	if old, ok := s.sessionID(r); ok {
		s.sessions.delete(old)
	}
	s.setSessionCookie(w, r, sid, sess.expires)
	s.log.Info("dashboard login", append([]any{"user", sess.username, "token_id", sess.tokenID}, client...)...)
	writeJSON(w, http.StatusOK, viewOf(*sess))
}

// codeRateLimited is the "code" of a 429 from the login limiter.
const codeRateLimited = "rate_limited"

// noteLockout logs, once per lockout, that this failure put the client into a
// lockout. d is the limiter decision for the failed attempt.
func (s *Server) noteLockout(d authlimit.Decision, client []any) {
	if d.LockoutOnFailure > 0 {
		s.log.Warn("dashboard login: client locked out",
			append([]any{"lockout", d.LockoutOnFailure.String()}, client...)...)
	}
}

// waitFloor delays a failed login until start+floor so every rejection takes
// at least the same time. It returns early if the request is cancelled.
func (s *Server) waitFloor(ctx context.Context, start time.Time) {
	if d := start.Add(s.floor).Sub(s.now()); d > 0 {
		s.sleep(ctx, d)
	}
}

// isTokenRejection separates "this credential is not acceptable" (401) from a
// backend failure such as a database error (500).
func isTokenRejection(err error) bool {
	return errors.Is(err, store.ErrNotFound) ||
		errors.Is(err, auth.ErrTokenRevoked) ||
		errors.Is(err, auth.ErrTokenExpired) ||
		errors.Is(err, store.ErrUserDisabled)
}

// sessionID reads the session cookie for this request's scheme.
func (s *Server) sessionID(r *http.Request) (string, bool) {
	c, err := r.Cookie(cookieName(s.secureRequest(r)))
	if err != nil || c.Value == "" {
		return "", false
	}
	return c.Value, true
}

// requireSession admits only requests with a live session whose token is
// still valid. The token is re-checked in the store on every request, so
// revoking it (or disabling its user) ends dashboard access at once rather
// than at session expiry.
func (s *Server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sid, ok := s.sessionID(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "not logged in")
			return
		}
		sess, ok := s.sessions.get(sid, s.now())
		if !ok {
			s.clearSessionCookie(w, r)
			writeError(w, http.StatusUnauthorized, "session expired; log in again")
			return
		}

		id, err := s.auth.TokenIdentity(r.Context(), sess.tokenID)
		switch {
		case err == nil && id.HasScope(auth.ScopeReview):
			s.sessions.refresh(sid, id.Scopes, id.Repos)
			sess.scopes, sess.repos = id.Scopes, id.Repos
		case err == nil || isTokenRejection(err):
			// Revoked, expired, user disabled, or review scope removed.
			s.sessions.delete(sid)
			s.clearSessionCookie(w, r)
			s.log.Info("dashboard session ended: token no longer valid",
				"user", sess.username, "token_id", sess.tokenID)
			writeError(w, http.StatusUnauthorized, "session is no longer valid; log in again")
			return
		default:
			// Cannot tell. Fail closed without destroying the session, so a
			// transient database error does not log everyone out.
			s.log.Error("dashboard: token re-check failed", "error", err, "token_id", sess.tokenID)
			writeError(w, http.StatusServiceUnavailable, "temporarily unavailable")
			return
		}

		ctx := context.WithValue(r.Context(), ctxKey{}, Principal{
			UserID:   sess.userID,
			Username: sess.username,
			TokenID:  sess.tokenID,
			Scopes:   sess.scopes,
			repos:    sess.repos,
		})
		ctx = context.WithValue(ctx, sessionKey{}, sess)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type sessionKey struct{}

// csrf guards state-changing methods. Two independent checks: the
// X-CSRF-Token header (a value only this app's JS, having read it from
// /api/session, can send) and a same-origin Origin header.
func (s *Server) csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			sess, _ := r.Context().Value(sessionKey{}).(session)
			got := r.Header.Get("X-CSRF-Token")
			if sess.csrf == "" || subtle.ConstantTimeCompare([]byte(got), []byte(sess.csrf)) != 1 || !s.sameOrigin(r) {
				writeError(w, http.StatusForbidden, "missing or invalid CSRF token")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// currentSession answers GET /api/session.
func (s *Server) currentSession(w http.ResponseWriter, r *http.Request) {
	sess, _ := r.Context().Value(sessionKey{}).(session)
	writeJSON(w, http.StatusOK, viewOf(sess))
}

// logout answers DELETE /api/session (already CSRF-checked).
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if sid, ok := s.sessionID(r); ok {
		s.sessions.delete(sid)
	}
	p, _ := PrincipalFrom(r.Context())
	s.log.Info("dashboard logout", append([]any{"user", p.Username, "token_id", p.TokenID}, clientip.From(r).LogAttrs()...)...)
	s.clearSessionCookie(w, r)
	w.WriteHeader(http.StatusNoContent)
}
