package main

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/demo"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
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
