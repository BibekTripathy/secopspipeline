package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"sync/atomic"
)

const (
	csrfCookie = "demo_csrf"
	csrfField  = "csrf"
	csrfBytes  = 32
)

// csrfKey is the per-epoch HMAC key. It lives only in memory and is replaced at
// every demo reset (Handler.Reset), so a form issued before a reset fails.
type csrfKey struct {
	key atomic.Pointer[[csrfBytes]byte]
}

func (k *csrfKey) rotate() error {
	var b [csrfBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Errorf("demo web: generate CSRF key: %w", err)
	}
	k.key.Store(&b)
	return nil
}

// mac is the form-field value for a cookie token: HMAC-SHA256 keyed by the
// epoch key, hex encoded. A token alone cannot produce it.
func (k *csrfKey) mac(token string) string {
	m := hmac.New(sha256.New, k.key.Load()[:])
	m.Write([]byte(token))
	return hex.EncodeToString(m.Sum(nil))
}

// valid reports, in constant time, whether field is the HMAC of token under the
// current key.
func (k *csrfKey) valid(token, field string) bool {
	if !wellFormedToken(token) || field == "" {
		return false
	}
	return hmac.Equal([]byte(k.mac(token)), []byte(field))
}

// wellFormedToken accepts exactly what newToken produces.
func wellFormedToken(s string) bool {
	if len(s) != 2*csrfBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func newToken() (string, error) {
	var b [csrfBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("demo web: generate CSRF token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// formToken returns the visitor's CSRF cookie token, setting a fresh cookie when
// there is none (or it is malformed), plus the matching hidden-field value. It
// must be called before the response body is written.
func (h *Handler) formToken(w http.ResponseWriter, r *http.Request) (field string, err error) {
	if c, cerr := r.Cookie(csrfCookie); cerr == nil && wellFormedToken(c.Value) {
		return h.csrf.mac(c.Value), nil
	}
	tok, err := newToken()
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name: csrfCookie, Value: tok, Path: "/demo/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	return h.csrf.mac(tok), nil
}

// csrfOK checks the double-submit pair of a posted form: the cookie and the
// hidden field, which must be that cookie's HMAC under this epoch's key.
func (h *Handler) csrfOK(r *http.Request) bool {
	c, err := r.Cookie(csrfCookie)
	if err != nil {
		return false
	}
	return h.csrf.valid(c.Value, r.PostFormValue(csrfField))
}
