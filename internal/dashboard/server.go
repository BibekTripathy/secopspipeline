// Package dashboard is the backend of the reviewer web dashboard: login,
// server-side sessions, CSRF protection, security headers and the embedded
// single-page app. It serves the reviewer UI that lets people with the
// "review" scope look at held pushes and the audit log.
//
// The package is mounted on the gateway's admin listener only (never the git
// listener); see cmd/gateway for the mounting rules. This file holds the
// Server type and its router; the JSON data endpoints (holds, audit,
// overview) attach to that router through protect and registerDataRoutes.
package dashboard

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/authlimit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/metrics"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
	"github.com/BibekTripathy/SecOpsPipeline/web"
)

// Authenticator is the slice of the store the dashboard needs. Login uses
// Authenticate once with the presented PAT; every later request re-checks the
// token by id with TokenIdentity, so the secret is never kept after login.
type Authenticator interface {
	Authenticate(ctx contextT, secret string) (auth.Identity, error)
	TokenIdentity(ctx contextT, tokenID string) (auth.Identity, error)
}

// Options configures a Server. Auth is required; the rest have defaults.
type Options struct {
	Auth Authenticator
	Log  *slog.Logger
	// Config is the dashboard configuration. A zero Config.LoginLimit means
	// "use the defaults" (config.Default().Dashboard.LoginLimit), so callers
	// that only set SessionTTL still get a working, bounded login limiter.
	Config config.DashboardConfig
	// Now is the clock; tests replace it to expire sessions. It is also the
	// login limiter's clock.
	Now func() time.Time
	// Metrics receives login failure and rate-limit counters. Optional; nil
	// records nothing.
	Metrics *metrics.Registry
	// FailureFloor is the minimum time a failed login takes to answer, so a
	// rejection cannot be told apart by timing. Zero means 250ms.
	FailureFloor time.Duration
	// sleep waits for d or until ctx is done; tests replace it.
	sleep func(ctx context.Context, d time.Duration)
	// Data feeds the JSON data endpoints. The zero value serves only login
	// and the SPA (used by the session tests).
	Data Data
}

// Data is what the holds, audit and overview endpoints read and act on.
// Either leave it all unset (no data routes) or set every field.
type Data struct {
	// DB is the hold and forward store.
	DB *store.DB
	// Reviewer decides holds. It must be the same type the `gateway review`
	// CLI uses, built over the serve process's audit log and outbox, so
	// approving here is exactly approving there.
	Reviewer *gateway.Reviewer
	// AuditPath is the audit log file, read (never written) by /api/audit.
	AuditPath string
	// HoldExpiry is the configured hold_expiry; zero means holds never expire.
	HoldExpiry time.Duration
}

func (d Data) enabled() bool { return d.DB != nil }

func (d Data) validate() error {
	if !d.enabled() {
		return nil
	}
	if d.Reviewer == nil || d.AuditPath == "" {
		return errors.New("dashboard: Data needs DB, Reviewer and AuditPath together")
	}
	return nil
}

// Server is the dashboard backend. Create it with New and mount Handler.
type Server struct {
	auth     Authenticator
	log      *slog.Logger
	cfg      config.DashboardConfig
	now      func() time.Time
	sessions *sessionStore
	router   *router
	handler  http.Handler
	index    []byte
	assets   fs.FS
	data     Data
	audit    auditCache
	counts   *overviewCounts
	countsMu sync.Mutex // guards counts, which ResetState replaces
	guard    *guard
	limiter  *authlimit.Limiter
	metrics  *metrics.Registry
	floor    time.Duration
	sleep    func(ctx context.Context, d time.Duration)
}

// defaultFailureFloor is the failed-login floor when Options.FailureFloor is 0.
const defaultFailureFloor = 250 * time.Millisecond

// sleepCtx waits for d or until ctx is cancelled.
func sleepCtx(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// New builds a Server. It fails only if the embedded SPA is missing, which
// means the binary was built without web/dist.
func New(opts Options) (*Server, error) {
	if opts.Auth == nil {
		return nil, errors.New("dashboard: Options.Auth is required")
	}
	if err := opts.Data.validate(); err != nil {
		return nil, err
	}
	if opts.Config.SessionTTL <= 0 {
		return nil, errors.New("dashboard: session TTL must be positive")
	}
	dist, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		return nil, fmt.Errorf("dashboard: embedded assets: %w", err)
	}
	index, err := fs.ReadFile(dist, "index.html")
	if err != nil {
		return nil, fmt.Errorf("dashboard: embedded index.html: %w (was web/dist built?)", err)
	}

	s := &Server{
		auth:     opts.Auth,
		log:      opts.Log,
		cfg:      opts.Config,
		now:      opts.Now,
		sessions: newSessionStore(),
		index:    index,
		assets:   dist,
		data:     opts.Data,
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.now == nil {
		s.now = time.Now
	}

	s.metrics = opts.Metrics
	s.floor = opts.FailureFloor
	if s.floor <= 0 {
		s.floor = defaultFailureFloor
	}
	s.sleep = opts.sleep
	if s.sleep == nil {
		s.sleep = sleepCtx
	}
	limit := opts.Config.LoginLimit
	if limit == (config.AuthLimitConfig{}) {
		limit = config.Default().Dashboard.LoginLimit
	}
	s.limiter, err = authlimit.New(limit.Limiter(), authlimit.WithClock(s.now))
	if err != nil {
		return nil, fmt.Errorf("dashboard: login_limit: %w", err)
	}

	s.guard = newGuard(s.log)
	s.audit.path = opts.Data.AuditPath
	if s.data.enabled() {
		s.counts = s.replayCounts()
	}
	s.router = newRouter(s.apiNotFound)
	s.router.handle(http.MethodPost, "/api/session", http.HandlerFunc(s.login))
	s.router.handle(http.MethodGet, "/api/session", s.protect(http.HandlerFunc(s.currentSession)))
	s.router.handle(http.MethodDelete, "/api/session", s.protect(http.HandlerFunc(s.logout)))
	s.registerDataRoutes()

	root := http.NewServeMux()
	root.Handle("/dashboard/", http.HandlerFunc(s.serveSPA))
	// Every /api/ response, handler-written or not, passes the redaction guard.
	root.Handle("/api/", s.guard.wrap(s.router))
	s.handler = securityHeaders(root)
	return s, nil
}

// replayCounts builds the overview counter over the audit log and replays the
// whole log once so the first request is cheap. A bad log must not stop
// startup: every request reports audit_intact false.
func (s *Server) replayCounts() *overviewCounts {
	c := newOverviewCounts(s.data.AuditPath, s.log)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.refresh(); err != nil {
		s.log.Warn("dashboard: overview could not read the whole audit log; "+
			"counting only the verified entries", "error", err, "entries_counted", c.f.Count())
	}
	return c
}

// ResetState discards everything the server derived from state that a demo
// reset replaced: it ends every admin session, rebuilds the overview counter
// over the (now restarted) audit log and drops the audit cache. It is safe to
// call while requests are in flight.
func (s *Server) ResetState() {
	s.sessions.clear()
	s.audit.reset()
	if s.data.enabled() {
		fresh := s.replayCounts()
		s.countsMu.Lock()
		s.counts = fresh
		s.countsMu.Unlock()
	}
}

// overviewCounter returns the current overview counter.
func (s *Server) overviewCounter() *overviewCounts {
	s.countsMu.Lock()
	defer s.countsMu.Unlock()
	return s.counts
}

// Handler returns the http.Handler to mount. It answers /dashboard/... and
// /api/...; everything it writes carries the security headers.
func (s *Server) Handler() http.Handler { return s.handler }

// registerDataRoutes attaches the holds, audit and overview endpoints, each
// through s.protect so they get session and CSRF enforcement. Without Data
// (the session tests) nothing is registered and /api/holds is a plain 404.
func (s *Server) registerDataRoutes() {
	if !s.data.enabled() {
		return
	}
	get, post := http.MethodGet, http.MethodPost
	s.router.handle(get, "/api/holds", s.protect(http.HandlerFunc(s.listHolds)))
	s.router.handle(get, "/api/holds/{id}", s.protect(http.HandlerFunc(s.showHold)))
	s.router.handle(post, "/api/holds/{id}/approve", s.protect(http.HandlerFunc(s.approveHold)))
	s.router.handle(post, "/api/holds/{id}/reject", s.protect(http.HandlerFunc(s.rejectHold)))
	s.router.handle(post, "/api/holds/{id}/expire", s.protect(http.HandlerFunc(s.expireHold)))
	s.router.handle(get, "/api/audit", s.protect(http.HandlerFunc(s.listAudit)))
	s.router.handle(get, "/api/overview", s.protect(http.HandlerFunc(s.overview)))
}

// protect wraps a data handler with the session check and, for state-changing
// methods, CSRF validation. The handler can read who is calling with
// PrincipalFrom.
func (s *Server) protect(next http.Handler) http.Handler {
	return s.requireSession(s.csrf(next))
}
