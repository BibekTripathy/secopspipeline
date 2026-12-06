// Package githttp serves git's smart-HTTP protocol in front of a quarantine
// repository.
//
// The handler does not interpret the protocol itself. It authenticates the
// caller, prepares a quarantine repo and then hands the request body to
// git-receive-pack, which runs the pre-receive hook that asks the gateway
// for a verdict. Git therefore remains the thing that accepts or rejects the
// push, and the developer gets a native git error with our findings in it.
package githttp

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/authlimit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/metrics"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// endpointRe splits a request path into a repository name and one of the
// three smart-HTTP endpoints. The repo name is validated separately by
// parseRepo rather than by this pattern, so the rules that keep traversal
// out of a repo name are stated once, in readable Go.
var endpointRe = regexp.MustCompile(`^/(.+)/(info/refs|git-receive-pack|git-upload-pack)$`)

// segmentRe is one legal path segment of a repository name.
var segmentRe = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]*$`)

// parseRepo validates and normalises the repository part of a request path.
//
// A name is at most two segments ("owner/name" or "name"), each of which
// must look like an identifier. That rules out "..", absolute paths and
// anything else that could walk out of the quarantine root, and the optional
// .git suffix is stripped so "acme/api" and "acme/api.git" are one repo.
func parseRepo(raw string) (string, bool) {
	raw = strings.TrimSuffix(raw, ".git")
	if raw == "" {
		return "", false
	}
	segments := strings.Split(raw, "/")
	if len(segments) > 2 {
		return "", false
	}
	for _, seg := range segments {
		if !segmentRe.MatchString(seg) {
			return "", false
		}
	}
	return raw, true
}

// Authenticator resolves a presented token to an identity.
type Authenticator interface {
	Authenticate(ctx context.Context, secret string) (auth.Identity, error)
}

// PushHandler runs a single receive-pack push through quarantine. The
// transport owns HTTP; everything about quarantine, scanning and forwarding
// lives behind this interface.
type PushHandler interface {
	// Advertise writes the ref advertisement for repo, as
	// git-receive-pack --advertise-refs would.
	Advertise(ctx context.Context, repo string, w io.Writer) error

	// Receive consumes a receive-pack request body and writes the
	// receive-pack response. It is responsible for quarantining, scanning,
	// reaching a verdict and forwarding a released push upstream.
	Receive(ctx context.Context, id auth.Identity, repo string, body io.Reader, w io.Writer) error
}

// DemoAccess is the demo-mode extension of Server: anonymous pushes into demo
// repositories. A Server with a nil Demo behaves exactly as without it.
type DemoAccess struct {
	// IsDemoRepo reports whether a normalised repository name is a demo
	// repository. Only those accept requests without credentials.
	IsDemoRepo func(repo string) bool
	// Anonymous builds the identity of a request that presented no
	// credentials: the reserved demo user, the hashed visitor as username,
	// the push scope, and the demo repos.
	Anonymous func(r *http.Request) auth.Identity
	// MaxBodyBytes caps a push into a demo repo, token holders included,
	// instead of Server.MaxBodyBytes. Zero keeps Server.MaxBodyBytes.
	MaxBodyBytes int64
	// PushesPerMinute and PushBurst are the sustained and burst push rate of
	// one anonymous visitor (keyed by clientip.Info.LimitKey, the salted
	// hash in demo mode). Excess pushes get 429. Zero PushesPerMinute means
	// unlimited.
	PushesPerMinute int
	PushBurst       int
}

// Server is the HTTP front end.
type Server struct {
	Auth   Authenticator
	Pushes PushHandler
	Log    *slog.Logger
	// Repos reports whether a normalised repository name ("owner/name",
	// no .git suffix) is configured on this gateway. It is required: a nil
	// Repos rejects every repository rather than accepting any name.
	Repos func(name string) bool
	// MaxBodyBytes caps a single push, measured after decompression. Zero
	// means unlimited.
	MaxBodyBytes int64
	// MaxConcurrentPushes caps receive-pack requests in flight; excess
	// requests get 503. Zero means unlimited.
	MaxConcurrentPushes int
	// PushesPerMinute is each user's sustained push rate and PushBurst the
	// most they may push at once (zero means PushesPerMinute). Excess pushes
	// get 429. A zero PushesPerMinute means unlimited.
	PushesPerMinute int
	PushBurst       int
	// AuthLimit, when set, backs off clients (by resolved address) that
	// present failing credentials. Nil means no limiting.
	AuthLimit *authlimit.Limiter
	// Metrics, when set, counts auth-limited requests. Nil-safe.
	Metrics *metrics.Registry
	// Demo, when set (demo mode only), lets requests without credentials push
	// to demo repositories. Nil in normal mode.
	Demo *DemoAccess
	// Public, when set (demo mode only), receives every request whose path is
	// not one of the git endpoints, instead of a 404. Git endpoints are never
	// routed to it. Nil in normal mode, which keeps the 404.
	Public http.Handler

	now         func() time.Time // test hook; defaults to time.Now
	initOnce    sync.Once
	slots       chan struct{}
	limiter     *rateLimiter
	demoLimiter *rateLimiter
}

// init builds the limiter state on first use so a Server literal needs no
// constructor.
func (s *Server) init() {
	s.initOnce.Do(func() {
		if s.now == nil {
			s.now = time.Now
		}
		if s.MaxConcurrentPushes > 0 {
			s.slots = make(chan struct{}, s.MaxConcurrentPushes)
		}
		if s.PushesPerMinute > 0 {
			s.limiter = newRateLimiter(s.PushesPerMinute, s.PushBurst)
		}
		if s.Demo != nil && s.Demo.PushesPerMinute > 0 {
			s.demoLimiter = newRateLimiter(s.Demo.PushesPerMinute, s.Demo.PushBurst)
		}
	})
}

// ResetDemoLimits forgets every anonymous visitor's push-rate state. The demo
// calls it at each reset, so limiter keys (salted hashes) do not outlive the
// salt that produced them.
func (s *Server) ResetDemoLimits() {
	s.init()
	if s.demoLimiter != nil {
		s.demoLimiter.reset()
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m := endpointRe.FindStringSubmatch(r.URL.Path)
	if m == nil {
		if s.Public != nil {
			s.Public.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
		return
	}
	repo, ok := parseRepo(m[1])
	if !ok {
		http.NotFound(w, r)
		return
	}
	endpoint := m[2]

	// Fetching is not the gateway's job: developers clone from the real
	// remote. Serving uploads here would only create a second, unscanned
	// path to the same objects.
	if endpoint == "git-upload-pack" || r.URL.Query().Get("service") == "git-upload-pack" {
		httpError(w, http.StatusForbidden, "this gateway only accepts pushes; clone from the upstream remote")
		return
	}

	id, anonymous, ok := s.authenticate(w, r, repo)
	if !ok {
		return
	}
	if !id.HasScope(auth.ScopePush) {
		httpError(w, http.StatusForbidden, "token lacks the push scope")
		return
	}

	// Checked after authentication so that callers without a valid token
	// cannot probe which repositories exist, and before any disk work.
	if s.Repos == nil || !s.Repos(repo) {
		notConfigured(w, repo)
		return
	}
	// A token restricted to other repos gets the very same 404, byte for
	// byte, so it cannot tell "forbidden" from "does not exist" and use the
	// difference to enumerate repositories.
	if !id.CanAccess(repo) {
		notConfigured(w, repo)
		return
	}

	switch {
	case endpoint == "info/refs" && r.Method == http.MethodGet:
		s.handleAdvertise(w, r, repo)
	case endpoint == "git-receive-pack" && r.Method == http.MethodPost:
		s.handleReceive(w, r, id, repo, anonymous)
	default:
		httpError(w, http.StatusMethodNotAllowed, "unsupported method for this endpoint")
	}
}

// notConfigured is the one 404 for both an unknown repository and one the
// token may not reach; keep them on this single path so they cannot diverge.
func notConfigured(w http.ResponseWriter, repo string) {
	httpError(w, http.StatusNotFound, fmt.Sprintf("repository %q is not configured on this gateway", repo))
}

// authenticate reads the PAT from Basic auth. Git sends the password field;
// the username is ignored, matching how GitHub treats token auth.
//
// In demo mode a request with no credentials to a demo repository is the
// anonymous visitor (anonymous true): no credential was presented, so the
// auth limiter is not involved. Credentials, when presented, are checked
// exactly as always, for demo repos too.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request, repo string) (auth.Identity, bool, bool) {
	_, token, ok := r.BasicAuth()
	if !ok || token == "" {
		if s.Demo != nil && s.Demo.IsDemoRepo != nil && s.Demo.Anonymous != nil && s.Demo.IsDemoRepo(repo) {
			return s.Demo.Anonymous(r), true, true
		}
		// The WWW-Authenticate header is what makes git prompt for
		// credentials rather than fail outright.
		w.Header().Set("WWW-Authenticate", `Basic realm="commit quarantine gateway"`)
		httpError(w, http.StatusUnauthorized, "authentication required")
		return auth.Identity{}, false, false
	}

	c := clientip.From(r)
	var (
		key string
		d   authlimit.Decision
	)
	if s.AuthLimit != nil {
		// Pre-charged: the attempt counts as a failure until Succeeded
		// refunds it. The token is not checked while locked out.
		key = c.LimitKey()
		d = s.AuthLimit.Attempt(key)
		if !d.Allowed {
			s.Metrics.ObserveAuthLimited("git", d.Scope)
			if d.GlobalTripped {
				s.Log.Warn("git auth rate limit tripped", append([]any{"scope", d.Scope,
					"retry_after", d.RetryAfter.String()}, c.LogAttrs()...)...)
			} else {
				s.Log.Debug("git auth rate limited", append([]any{"scope", d.Scope,
					"retry_after", d.RetryAfter.String()}, c.LogAttrs()...)...)
			}
			w.Header().Set("Retry-After", strconv.Itoa(d.RetryAfterSeconds()))
			httpError(w, http.StatusTooManyRequests, "too many failed authentication attempts; try again later")
			return auth.Identity{}, false, false
		}
	}

	id, err := s.Auth.Authenticate(r.Context(), token)
	if err != nil {
		if s.AuthLimit != nil {
			if isTokenRejection(err) {
				if d.LockoutOnFailure > 0 {
					s.Log.Warn("git auth: client locked out",
						append([]any{"lockout", d.LockoutOnFailure.String()}, c.LogAttrs()...)...)
				}
			} else {
				s.AuthLimit.Succeeded(key) // a backend fault is not the client's failure
			}
		}
		s.Log.Warn("rejected push credential", append(c.LogAttrs(), "error", err)...)
		w.Header().Set("WWW-Authenticate", `Basic realm="commit quarantine gateway"`)
		// The reason is deliberately vague to the caller; the detail is in
		// the gateway log.
		httpError(w, http.StatusUnauthorized, "invalid credentials")
		return auth.Identity{}, false, false
	}
	if s.AuthLimit != nil {
		s.AuthLimit.Succeeded(key)
	}
	return id, false, true
}

// isTokenRejection reports whether err means the credential itself was
// refused, as opposed to the backend failing to answer.
func isTokenRejection(err error) bool {
	return errors.Is(err, store.ErrNotFound) ||
		errors.Is(err, auth.ErrTokenRevoked) ||
		errors.Is(err, auth.ErrTokenExpired) ||
		errors.Is(err, store.ErrUserDisabled)
}

func (s *Server) handleAdvertise(w http.ResponseWriter, r *http.Request, repo string) {
	if r.URL.Query().Get("service") != "git-receive-pack" {
		httpError(w, http.StatusForbidden, "dumb http protocol is not supported")
		return
	}

	// The advertisement is buffered so that a refusal (a demo reset) can
	// still become a 503: nothing is sent until Advertise has succeeded or
	// failed. A ref advertisement is a few KB.
	var adv bytes.Buffer
	err := s.Pushes.Advertise(r.Context(), repo, &adv)
	if errors.Is(err, gateway.ErrResetting) {
		s.resetting(w)
		return
	}
	if err != nil {
		// Nothing useful can be advertised. Say so rather than send a
		// truncated body that git reports as a protocol error.
		s.Log.Error("advertise refs", "repo", repo, "error", err)
		httpError(w, http.StatusInternalServerError, "could not advertise refs")
		return
	}

	setGitHeaders(w, "application/x-git-receive-pack-advertisement")
	if err := writePktLine(w, "# service=git-receive-pack\n"); err != nil {
		s.Log.Error("write advertisement header", "error", err)
		return
	}
	if err := writeFlush(w); err != nil {
		s.Log.Error("write advertisement flush", "error", err)
		return
	}
	if _, err := w.Write(adv.Bytes()); err != nil {
		s.Log.Error("write advertisement", "repo", repo, "error", err)
	}
}

// resetting answers a request refused because the demo is being reset. It is
// only ever called before any response byte is written.
func (s *Server) resetting(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "60")
	httpError(w, http.StatusServiceUnavailable, gateway.ErrResetting.Error())
}

func (s *Server) handleReceive(w http.ResponseWriter, r *http.Request, id auth.Identity, repo string, anonymous bool) {
	s.init()

	// Pushes into a demo repo, anonymous or with a token, get the demo's
	// smaller size cap.
	maxBody := s.MaxBodyBytes
	if s.Demo != nil && s.Demo.MaxBodyBytes > 0 && s.Demo.IsDemoRepo != nil && s.Demo.IsDemoRepo(repo) {
		maxBody = s.Demo.MaxBodyBytes
	}

	if s.limiter != nil {
		if ok, wait := s.limiter.allow(id.User.Username, s.now()); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)))
			httpError(w, http.StatusTooManyRequests, "push rate limit exceeded")
			return
		}
	}
	// Anonymous visitors are also limited on their own, keyed by the hashed
	// visitor; checked before taking a concurrency slot, like the limiter above.
	if anonymous && s.demoLimiter != nil {
		if ok, wait := s.demoLimiter.allow(clientip.From(r).LimitKey(), s.now()); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)))
			httpError(w, http.StatusTooManyRequests, "push rate limit exceeded")
			return
		}
	}
	if s.slots != nil {
		select {
		case s.slots <- struct{}{}:
			defer func() { <-s.slots }()
		default:
			w.Header().Set("Retry-After", "5")
			httpError(w, http.StatusServiceUnavailable, "too many pushes in progress; try again shortly")
			return
		}
	}

	gzipped := strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip")
	if maxBody > 0 && !gzipped && r.ContentLength > maxBody {
		s.tooLarge(w, maxBody)
		return
	}

	var tripped atomic.Bool
	body, err := requestBody(r, maxBody, &tripped)
	if err != nil {
		if tripped.Load() {
			s.tooLarge(w, maxBody)
			return
		}
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer body.Close()

	// Headers are deferred until git produces output, which it only does
	// after reading the whole body; that keeps a 413 possible.
	lw := &lazyWriter{ResponseWriter: w, contentType: "application/x-git-receive-pack-result", tripped: &tripped}
	err = s.Pushes.Receive(r.Context(), id, repo, body, lw)
	if errors.Is(err, gateway.ErrResetting) && !lw.sent {
		// Receive enters the reset gate before reading the body or writing
		// anything, so the lazyWriter has not started.
		s.resetting(w)
		return
	}
	switch {
	case tripped.Load() && !lw.sent:
		s.tooLarge(w, maxBody)
		return
	case tripped.Load():
		s.Log.Error("push exceeded size limit after the response began", "repo", repo, "actor", id.User.Username)
	}
	// An empty result is still a valid 200.
	lw.start()
	if err != nil {
		s.Log.Error("receive push", "repo", repo, "actor", id.User.Username, "error", err)
	}
}

func (s *Server) tooLarge(w http.ResponseWriter, max int64) {
	httpError(w, http.StatusRequestEntityTooLarge,
		fmt.Sprintf("push exceeds the %d-byte limit", max))
}

// requestBody unwraps gzip, which git uses when the client sets
// Content-Encoding, and enforces the size cap on the decompressed stream so a
// small gzip bomb cannot expand past it. The raw stream is capped too, as a
// cheap second line. Either layer tripping sets tripped.
func requestBody(r *http.Request, max int64, tripped *atomic.Bool) (io.ReadCloser, error) {
	var body io.Reader = r.Body
	if max > 0 {
		body = &limitedReader{r: body, max: max, tripped: tripped}
	}
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(body)
		if err != nil {
			return nil, fmt.Errorf("decompress request body: %w", err)
		}
		body = gz
		if max > 0 {
			body = &limitedReader{r: gz, max: max, tripped: tripped}
		}
	}
	return struct {
		io.Reader
		io.Closer
	}{body, r.Body}, nil
}

// setGitHeaders sends the no-cache headers git's smart HTTP protocol
// requires; a cached advertisement would make a client push against a stale
// ref.
func setGitHeaders(w http.ResponseWriter, contentType string) {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Cache-Control", "no-cache, max-age=0, must-revalidate")
	h.Set("Pragma", "no-cache")
	h.Set("Expires", "Fri, 01 Jan 1980 00:00:00 GMT")
	w.WriteHeader(http.StatusOK)
}

func httpError(w http.ResponseWriter, code int, msg string) {
	http.Error(w, msg, code)
}

// ExitCode extracts a child process exit code, or -1.
func ExitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}
