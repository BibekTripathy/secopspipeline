package dashboard

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
)

// Cookie names. Over TLS the __Host- prefix makes browsers insist on Secure,
// Path=/ and no Domain, so a sibling subdomain cannot plant or shadow it.
// Browsers refuse __Host- cookies on plain HTTP, so loopback use gets the
// unprefixed name.
const (
	cookieNameTLS   = "__Host-sqg_dashboard"
	cookieNamePlain = "sqg_dashboard"
)

// session is one logged-in reviewer. It holds who they are, never the PAT:
// the secret is used once at login and dropped.
type session struct {
	tokenID  string
	userID   string
	username string
	scopes   []auth.Scope
	repos    []string
	csrf     string
	created  time.Time
	expires  time.Time
}

// sessionStore keeps sessions in memory. They die with the process, which is
// acceptable for a reviewer UI: a restart means logging in again.
type sessionStore struct {
	mu   sync.Mutex
	byID map[string]*session
}

func newSessionStore() *sessionStore {
	return &sessionStore{byID: map[string]*session{}}
}

// randomString returns n random bytes as unpadded base64url.
func randomString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("random: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// create stores a new session and returns its id. Expired sessions are pruned
// here, so the map cannot grow without bound and no background goroutine (and
// shutdown handling for it) is needed.
func (st *sessionStore) create(sess *session, now time.Time) (string, error) {
	id, err := randomString(32)
	if err != nil {
		return "", err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	for k, v := range st.byID {
		if !now.Before(v.expires) {
			delete(st.byID, k)
		}
	}
	st.byID[id] = sess
	return id, nil
}

// get returns a copy of the live session, or false if unknown or expired
// (expired ones are removed on the spot).
func (st *sessionStore) get(id string, now time.Time) (session, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	s, ok := st.byID[id]
	if !ok {
		return session{}, false
	}
	if !now.Before(s.expires) {
		delete(st.byID, id)
		return session{}, false
	}
	return *s, true
}

// refresh updates the authorisation fields of a live session from a freshly
// re-checked token, so a narrowed repo allowlist applies immediately.
func (st *sessionStore) refresh(id string, scopes []auth.Scope, repos []string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if s, ok := st.byID[id]; ok {
		s.scopes, s.repos = scopes, repos
	}
}

// clear ends every session.
func (st *sessionStore) clear() {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.byID = map[string]*session{}
}

func (st *sessionStore) delete(id string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.byID, id)
}

// secureRequest reports whether cookies for this request should be Secure:
// the connection is TLS, or the operator declared an https public origin
// because a reverse proxy terminates TLS in front of us.
func (s *Server) secureRequest(r *http.Request) bool {
	return r.TLS != nil || strings.HasPrefix(s.cfg.Origin, "https://")
}

func cookieName(secure bool) string {
	if secure {
		return cookieNameTLS
	}
	return cookieNamePlain
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, id string, expires time.Time) {
	secure := s.secureRequest(r)
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName(secure),
		Value:    id,
		Path:     "/",
		Expires:  expires,
		MaxAge:   int(expires.Sub(s.now()).Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	secure := s.secureRequest(r)
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName(secure),
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
}
