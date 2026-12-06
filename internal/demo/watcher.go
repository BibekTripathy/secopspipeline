package demo

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Watcher notices demo resets, whichever process did them, by watching the
// epoch file that every reset rewrites. When the epoch changes it runs the
// registered callbacks in registration order, so in-memory state tied to the
// old epoch (sessions, caches, salts, limiters) is replaced.
//
// The first Check only records the current epoch: state built at startup
// already belongs to it.
type Watcher struct {
	dir string
	log *slog.Logger

	mu   sync.Mutex
	last string
	seen bool
	cbs  []func(epoch string)
}

// NewWatcher watches the epoch file in dir (Config.DemoDir). log may be nil.
func NewWatcher(dir string, log *slog.Logger) *Watcher {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Watcher{dir: dir, log: log}
}

// OnReset registers a callback to run, after earlier ones, whenever a new
// epoch is observed. Register before Run starts.
func (w *Watcher) OnReset(fn func(epoch string)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.cbs = append(w.cbs, fn)
}

// Check reads the epoch once and runs the callbacks if it changed since the
// last Check. It logs "demo reset observed" before any callback runs, then
// reports whether a reset was observed. Calls are serialised,
// so a poll and a direct call after an in-process reset cannot run the
// callbacks twice for one epoch.
func (w *Watcher) Check() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	epoch, err := ReadEpoch(w.dir)
	if err != nil {
		w.log.Warn("demo epoch unreadable", "error", err)
		return false
	}
	if !w.seen {
		w.seen, w.last = true, epoch
		return false
	}
	if epoch == w.last {
		return false
	}
	w.last = epoch
	// Log before the callbacks: their effects (ended sessions, rebuilt state)
	// are visible to others, so the observation must already be on record.
	w.log.Info("demo reset observed", "epoch", epoch)
	for _, fn := range w.cbs {
		fn(epoch)
	}
	return true
}

// Run checks every interval until ctx ends.
func (w *Watcher) Run(ctx context.Context, every time.Duration) {
	w.Check() // record the starting epoch
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.Check()
		}
	}
}
