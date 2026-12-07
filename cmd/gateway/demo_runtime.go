package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/demo"
	"github.com/BibekTripathy/SecOpsPipeline/internal/demo/feed"
	"github.com/BibekTripathy/SecOpsPipeline/internal/demo/web"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/hook"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
	"github.com/BibekTripathy/SecOpsPipeline/internal/transport/githttp"
)

// epochPollEvery is how often serve looks for a reset done by another
// process (`gateway demo reset`).
const epochPollEvery = 2 * time.Second

// demoGate returns the reset gate for cfg, or the nil interface in normal
// mode, so callers can assign it to a Gate field without a typed-nil trap.
// The `gateway review` and `gateway retry` CLIs use it too, so they cannot
// overlap a reset running in another process.
func demoGate(cfg *config.Config) gateway.Gate {
	if cfg == nil || !cfg.Demo.Enabled {
		return nil
	}
	return demo.NewGate(cfg.DemoDir(), cfg.Demo.ResetWait)
}

// demoRuntime is everything serve adds in demo mode: the gate shared by the
// gateway, outbox and reviewers, the epoch watcher, and the reset timer.
// It is nil in normal mode, and then serve builds no gate, timer or watcher.
type demoRuntime struct {
	cfg     *config.Config
	db      *store.DB
	log     *slog.Logger
	gate    *demo.Gate
	Watcher *demo.Watcher
	now     func() time.Time

	// Feed is the live verdict feed behind /demo/events; built by mountPublic.
	Feed *feed.Feed

	hasher  *demo.Hasher // salted visitor identity; nil until Prepare
	visitor auth.User    // the reserved, disabled demo-visitor user
}

// newDemoRuntime returns nil unless demo mode is enabled. It does not touch
// disk; call Start for the startup checks.
func newDemoRuntime(cfg *config.Config, db *store.DB, log *slog.Logger) *demoRuntime {
	if !cfg.Demo.Enabled {
		return nil
	}
	return &demoRuntime{
		cfg:     cfg,
		db:      db,
		log:     log,
		gate:    demo.NewGate(cfg.DemoDir(), cfg.Demo.ResetWait),
		Watcher: demo.NewWatcher(cfg.DemoDir(), log),
		now:     time.Now,
	}
}

// Gate returns the gate to put on the Gateway, Outbox and Reviewers: the nil
// interface when r is nil (normal mode).
func (r *demoRuntime) Gate() gateway.Gate {
	if r == nil {
		return nil
	}
	return r.gate
}

// demoBanner is the loud startup warning.
func demoBanner(cfg *config.Config) string {
	repos := make([]string, 0, len(cfg.Repos))
	for name, r := range cfg.Repos {
		if r.Demo {
			repos = append(repos, name)
		}
	}
	sort.Strings(repos)
	return fmt.Sprintf("DEMO MODE: anonymous pushes to %s, everything is wiped every %s; never run this with real repositories",
		strings.Join(repos, ", "), cfg.Demo.ResetInterval)
}

// ResetNow wipes the demo and tells the watcher at once, rather than leaving
// it to the next poll.
func (r *demoRuntime) ResetNow(ctx context.Context) (demo.ResetResult, error) {
	res, err := demo.Reset(ctx, r.cfg, r.db, r.gate, r.now())
	if err != nil {
		return res, err
	}
	r.Watcher.Check()
	return res, nil
}

// InitialReset runs one reset when no epoch exists yet (first run), so the
// instance starts from a known empty state whose audit chain begins with a
// demo-reset entry. It reports whether it reset.
func (r *demoRuntime) InitialReset(ctx context.Context) (bool, error) {
	epoch, err := demo.ReadEpoch(r.cfg.DemoDir())
	if err != nil {
		return false, err
	}
	if epoch != "" {
		return false, nil
	}
	res, err := demo.Reset(ctx, r.cfg, r.db, r.gate, r.now())
	if err != nil {
		return false, err
	}
	r.logReset("first run: demo initialised", res)
	return true, nil
}

func (r *demoRuntime) logReset(msg string, res demo.ResetResult) {
	r.log.Info(msg,
		"holds_removed", res.Holds, "forwards_removed", res.Forwards,
		"previous_audit_entries", res.PrevAuditEntries, "previous_audit_head", res.PrevAuditHead,
		"upstreams", len(res.Upstreams), "epoch", res.Epoch)
}

// RunTimer resets the demo at every UTC multiple of the reset interval until
// ctx ends. A failed reset is logged and retried at the next boundary.
func (r *demoRuntime) RunTimer(ctx context.Context) {
	for {
		now := r.now()
		next := demo.NextReset(now, r.cfg.Demo.ResetInterval)
		if next.IsZero() {
			return
		}
		t := time.NewTimer(next.Sub(now))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		// The timer can fire marginally early on a coarse clock; do not
		// reset twice for one boundary.
		if r.now().Before(next) {
			continue
		}
		res, err := r.ResetNow(ctx)
		if err != nil {
			r.log.Error("scheduled demo reset failed; nothing may have been wiped, will try at the next boundary", "error", err)
			continue
		}
		r.logReset("scheduled demo reset complete", res)
	}
}

// Prepare readies the visitor identity: it ensures the reserved disabled
// demo-visitor user exists (refusing to start if an enabled one does), builds
// the salted hasher, and registers the salt rotation on the watcher. Call it
// before the watcher starts. Nothing is created in normal mode, where the
// runtime is nil.
func (r *demoRuntime) Prepare(ctx context.Context) error {
	u, err := demo.EnsureVisitorUser(ctx, r.db)
	if err != nil {
		return err
	}
	h, err := demo.NewHasher()
	if err != nil {
		return err
	}
	r.visitor, r.hasher = u, h
	r.Watcher.OnReset(func(string) {
		// If this fails the old salt stays: visitors keep their identities
		// for another cycle, which is worse for privacy than a fresh salt
		// but better than refusing service. It is logged loudly.
		if err := h.Rotate(); err != nil {
			r.log.Error("demo reset: could not rotate the visitor salt; the previous salt stays in use", "error", err)
		}
	})
	return nil
}

// Anonymiser is the function giving every logged client its hashed visitor
// identity, or nil in normal mode (logs then carry the plain address).
func (r *demoRuntime) Anonymiser() func(netip.Addr) string {
	if r == nil || r.hasher == nil {
		return nil
	}
	return r.hasher.Visitor
}

// Admit is the Gateway.Admit callback, or nil in normal mode.
func (r *demoRuntime) Admit() func(context.Context, string, auth.Identity, []hook.RefUpdate) error {
	if r == nil {
		return nil
	}
	return (&demo.Admission{Cfg: r.cfg, DB: r.db, Now: r.now}).Admit
}

// GitAccess is what the git listener needs to take anonymous pushes into demo
// repos, or nil in normal mode. The anonymous identity is the reserved user
// named by the hashed visitor, holding only the push scope on the demo repos.
func (r *demoRuntime) GitAccess(scanMaxPushBytes int64) *githttp.DemoAccess {
	if r == nil {
		return nil
	}
	caps := r.cfg.Demo.Caps
	maxBody := caps.MaxPushBytes
	if scanMaxPushBytes > 0 && scanMaxPushBytes < maxBody {
		maxBody = scanMaxPushBytes
	}
	repos := r.cfg.DemoRepos()
	return &githttp.DemoAccess{
		IsDemoRepo: r.cfg.IsDemoRepo,
		Anonymous: func(req *http.Request) auth.Identity {
			c := clientip.From(req)
			name := c.Visitor
			if name == "" { // cannot happen once Anonymiser is wired; never fall back to the address
				name = r.hasher.Visitor(c.Client)
			}
			return auth.Identity{
				User:   auth.User{ID: r.visitor.ID, Username: name},
				Scopes: []auth.Scope{auth.ScopePush},
				Repos:  repos,
			}
		},
		MaxBodyBytes:    maxBody,
		PushesPerMinute: caps.PushesPerIPPerMinute,
		PushBurst:       caps.PushBurst,
	}
}

// mountPublic puts the public demo pages on the git listener's server (its
// Public handler) and ties their per-epoch state (CSRF key, decision limiter)
// to the watcher, so a reset invalidates forms issued before it. Register it
// before the watcher starts. rev decides holds: the same Reviewer, over the
// same audit log and outbox, as the dashboard and `gateway review`. It does
// nothing in normal mode (r nil), where Public stays nil and every non-git path
// on the public listener is a 404. anchors is what the audit page reads the
// published anchors from (serve's recording sink; nil shows none).
func (r *demoRuntime) mountPublic(srv *githttp.Server, rev web.Decider, anchors web.AnchorSource) error {
	if r == nil {
		return nil
	}
	fd, err := feed.New(feed.Options{
		AuditLog:   r.cfg.AuditLogPath(),
		ReportsDir: r.cfg.ReportsDir(),
		EpochDir:   r.cfg.DemoDir(),
		Log:        r.log,
	})
	if err != nil {
		return err
	}
	r.Feed = fd
	pages, err := web.New(web.Options{
		Config:        r.cfg,
		DB:            r.db,
		Reviewer:      rev,
		VisitorUserID: r.visitor.ID,
		Log:           r.log,
		Now:           r.now,
		Feed:          fd,
		Anchors:       anchors,
	})
	if err != nil {
		return err
	}
	srv.Public = pages
	r.Watcher.OnReset(func(string) { pages.Reset() })
	// The feed swaps in a fresh audit follower and tells every open stream.
	r.Watcher.OnReset(func(string) { fd.Reset() })
	return nil
}

// RunFeed polls the audit log for the live feed until ctx ends. It is a no-op
// in normal mode and before mountPublic.
func (r *demoRuntime) RunFeed(ctx context.Context) {
	if r == nil || r.Feed == nil {
		return
	}
	r.Feed.Run(ctx)
}

// CloseFeed ends every open event stream. Serve calls it before the public
// server's Shutdown, which would otherwise wait out its whole timeout for
// streams that never end on their own.
func (r *demoRuntime) CloseFeed() {
	if r == nil || r.Feed == nil {
		return
	}
	r.Feed.Close()
}
