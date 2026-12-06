package demo

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// ResetResult describes what a reset did.
type ResetResult struct {
	Holds, Forwards  int // rows removed
	PrevAuditEntries int // verified entries of the audit chain that was replaced
	PrevAuditHead    string
	Epoch            string
	Upstreams        []string // bare repos recreated
}

// Reset wipes the demo: database rows, quarantine and report files, every
// upstream repo, and the audit chain, which restarts with one demo-reset
// entry. Users and tokens survive.
//
// It refuses unless demo mode is enabled and CheckStartup passes, then holds
// the gate exclusively for the whole run, so no push, decision or forward
// overlaps it. Every step is idempotent (deleting what is already gone,
// re-initialising a repo, restarting a chain), so a reset that fails part way
// is safe to re-run; the gate's marker is removed on return either way.
func Reset(ctx context.Context, cfg *config.Config, db *store.DB, gate *Gate, now time.Time) (ResetResult, error) {
	var res ResetResult
	if !cfg.Demo.Enabled {
		return res, fmt.Errorf("demo mode is not enabled; refusing to wipe anything")
	}
	if err := CheckStartup(cfg); err != nil {
		return res, err
	}
	release, err := gate.Exclusive(ctx, cfg.Demo.ResetWait)
	if err != nil {
		return res, err
	}
	defer release()

	if res.Holds, res.Forwards, err = db.WipeDemo(ctx); err != nil {
		return res, err
	}
	for _, dir := range []string{cfg.QuarantineDir(), cfg.ReportsDir()} {
		if err := emptyDir(dir); err != nil {
			return res, err
		}
	}
	for _, name := range sortedRepoNames(cfg) {
		p, err := config.LocalRepoPath(cfg.Repos[name].URL)
		if err != nil {
			return res, fmt.Errorf("demo reset: repo %q: %w", name, err)
		}
		if err := os.RemoveAll(p); err != nil {
			return res, fmt.Errorf("demo reset: repo %q: %w", name, err)
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return res, fmt.Errorf("demo reset: repo %q: %w", name, err)
		}
		if out, err := exec.CommandContext(ctx, "git", "init", "--bare", "--quiet", "--initial-branch=main", p).CombinedOutput(); err != nil {
			return res, fmt.Errorf("demo reset: repo %q: git init: %v: %s", name, err, strings.TrimSpace(string(out)))
		}
		res.Upstreams = append(res.Upstreams, p)
	}

	epoch, err := newEpoch()
	if err != nil {
		return res, err
	}
	next := NextReset(now, cfg.Demo.ResetInterval)
	// The entry is built inside RestartChain's callback from the count and
	// head it measured under the audit file lock, so it describes exactly the
	// chain it replaced.
	_, n, head, err := audit.RestartChain(cfg.AuditLogPath(), func(prevCount int, prevHead string) audit.Entry {
		return audit.Entry{
			Time:    now.UTC(),
			PushID:  "demo-reset-" + epoch[:8],
			Actor:   "system",
			Verdict: "demo-reset",
			Reasons: []string{
				fmt.Sprintf("previous chain: %d entries, head %s", prevCount, prevHead),
				"next reset: " + next.Format(time.RFC3339),
			},
		}
	})
	if err != nil {
		return res, err
	}
	res.PrevAuditEntries, res.PrevAuditHead = n, head
	if err := storeEpoch(cfg.DemoDir(), epoch); err != nil {
		return res, err
	}
	res.Epoch = epoch
	return res, nil
}

func sortedRepoNames(cfg *config.Config) []string {
	names := make([]string, 0, len(cfg.Repos))
	for n := range cfg.Repos {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// emptyDir removes every child of dir (never following symlinks) and
// recreates dir if it is missing.
func emptyDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("demo reset: %w", err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("demo reset: %w", err)
	}
	for _, e := range ents {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return fmt.Errorf("demo reset: %w", err)
		}
	}
	return nil
}
