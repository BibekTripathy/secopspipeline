package demo

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// ErrResetting is returned by Gate.Enter while a reset is running or waiting
// to run.
//
// It is a distinct type with a Resetting method so that internal/gateway can
// recognise it without importing this package and report its own
// gateway.ErrResetting.
var ErrResetting error = resettingError{}

type resettingError struct{}

func (resettingError) Error() string   { return "demo is resetting; try again in a minute" }
func (resettingError) Resetting() bool { return true }

const (
	lockFile   = "reset.lock"
	markerFile = "reset.pending"
	// pollEvery is how often Exclusive retries a lock it could not get.
	pollEvery = 50 * time.Millisecond
	// markerGrace is added to the reset wait before a marker counts as stale.
	markerGrace = time.Minute
)

// Gate keeps pushes, decisions and forwards from overlapping a reset, across
// processes. It is a readers-writer lock on a file: work takes it shared
// (Enter), a reset takes it exclusive (Exclusive).
//
// The lock is flock(2) on reset.lock. Each Enter and Exclusive opens its own
// descriptor, because flock locks belong to the open file description:
// sharing one descriptor would let several holders in one process release
// each other's locks, and would make a shared lock invisible to an exclusive
// request made by the same process.
//
// A bare shared/exclusive lock would let a steady stream of new shared holders
// starve a reset forever. So Exclusive first writes the marker reset.pending,
// and Enter refuses while the marker is present: new work is turned away at
// once, in-flight work drains, and the exclusive lock then becomes free.
//
// A marker left by a crashed reset must not turn visitors away for good. Enter
// first tries the shared lock without blocking. If that fails, a reset holds
// the exclusive lock: ErrResetting. If it succeeds and a marker exists, the
// reset is merely waiting, or it crashed. A waiting reset gives up after its
// wait, so a marker older than wait + 1 minute (by mtime) is stale and ignored.
type Gate struct {
	dir  string
	wait time.Duration
}

// NewGate returns a gate keeping its files in dir. wait is the reset wait that
// Exclusive will be called with; it only decides when a marker is stale.
func NewGate(dir string, wait time.Duration) *Gate {
	return &Gate{dir: dir, wait: wait}
}

func (g *Gate) lockPath() string   { return filepath.Join(g.dir, lockFile) }
func (g *Gate) markerPath() string { return filepath.Join(g.dir, markerFile) }

// open opens a fresh descriptor on the lock file.
func (g *Gate) open() (*os.File, error) {
	if err := os.MkdirAll(g.dir, 0o700); err != nil {
		return nil, fmt.Errorf("demo gate: %w", err)
	}
	f, err := os.OpenFile(g.lockPath(), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("demo gate: %w", err)
	}
	return f, nil
}

// tryFlock takes how|LOCK_NB, retrying on EINTR. busy is true when the lock is
// held by someone else.
func tryFlock(f *os.File, how int) (busy bool, err error) {
	for {
		err = syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB)
		switch err {
		case syscall.EINTR:
			continue
		case nil:
			return false, nil
		case syscall.EWOULDBLOCK:
			return true, nil
		}
		return false, err
	}
}

// releaser returns an idempotent function that runs fn once.
func releaser(fn func()) func() {
	var once sync.Once
	return func() { once.Do(fn) }
}

// Enter registers one unit of work. It returns ErrResetting if a reset is
// running or waiting to run. The returned release must be called when the work
// is done; it is idempotent.
func (g *Gate) Enter() (release func(), err error) {
	f, err := g.open()
	if err != nil {
		return nil, err
	}
	busy, err := tryFlock(f, syscall.LOCK_SH)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("demo gate: %w", err)
	}
	if busy {
		f.Close()
		return nil, ErrResetting
	}
	if fi, err := os.Stat(g.markerPath()); err == nil && time.Since(fi.ModTime()) < g.wait+markerGrace {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
		return nil, ErrResetting
	}
	return releaser(func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}), nil
}

// Exclusive turns new work away, waits up to wait for in-flight work to
// finish, and returns holding the gate alone. On timeout (or cancellation of
// ctx) nothing is held and the marker is removed. release removes the marker
// and then unlocks; it is idempotent.
func (g *Gate) Exclusive(ctx context.Context, wait time.Duration) (release func(), err error) {
	f, err := g.open()
	if err != nil {
		return nil, err
	}
	// Marker first, so new Enters are refused while the shared holders drain.
	// A stale marker from a crashed reset is simply overwritten.
	content := fmt.Sprintf("%s pid=%d\n", time.Now().UTC().Format(time.RFC3339), os.Getpid())
	if err := os.WriteFile(g.markerPath(), []byte(content), 0o600); err != nil {
		f.Close()
		return nil, fmt.Errorf("demo gate: %w", err)
	}
	fail := func(err error) (func(), error) {
		os.Remove(g.markerPath())
		f.Close()
		return nil, err
	}

	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(pollEvery)
	defer tick.Stop()
	for {
		busy, err := tryFlock(f, syscall.LOCK_EX)
		if err != nil {
			return fail(fmt.Errorf("demo gate: %w", err))
		}
		if !busy {
			break
		}
		select {
		case <-ctx.Done():
			return fail(fmt.Errorf("demo reset: %w; nothing was reset", ctx.Err()))
		case <-deadline.C:
			return fail(fmt.Errorf("demo reset: in-flight pushes did not finish within %s; nothing was reset", wait))
		case <-tick.C:
		}
	}
	return releaser(func() {
		os.Remove(g.markerPath())
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}), nil
}
