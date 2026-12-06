package gateway

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/quarantine"
)

// switchGate refuses with ErrResetting while closed, and counts what it let in.
type switchGate struct {
	mu       sync.Mutex
	closed   bool
	enters   int
	active   int
	maxDepth int
}

func (g *switchGate) Enter() (func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, ErrResetting
	}
	g.enters++
	g.active++
	if g.active > g.maxDepth {
		g.maxDepth = g.active
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			g.active--
		})
	}, nil
}

func (g *switchGate) setClosed(v bool) { g.mu.Lock(); g.closed = v; g.mu.Unlock() }

func TestAdvertiseAndReceiveRefusedBeforeTouchingDisk(t *testing.T) {
	root := filepath.Join(t.TempDir(), "quarantine")
	qm, err := quarantine.New(root, quarantine.Options{})
	if err != nil {
		t.Fatal(err)
	}
	g, _, _ := newForwardGateway(t, &fakePusher{})
	g.Quarantine = qm
	g.Gate = &switchGate{closed: true}

	// quarantine.New lays out its own subdirectories; what matters is that
	// the refused calls add nothing to them.
	before := tree(t, root)

	var sink discard
	if err := g.Advertise(context.Background(), "acme/api", &sink); !errors.Is(err, ErrResetting) {
		t.Errorf("Advertise = %v, want ErrResetting", err)
	}
	err = g.Receive(context.Background(), auth.Identity{}, "acme/api", panicReader{}, &sink)
	if !errors.Is(err, ErrResetting) {
		t.Errorf("Receive = %v, want ErrResetting", err)
	}
	if after := tree(t, root); !reflect.DeepEqual(before, after) {
		t.Errorf("refused operations changed the quarantine root: before %v after %v", before, after)
	}
	if sink.n != 0 {
		t.Errorf("refused operations wrote %d bytes", sink.n)
	}
}

// tree lists every path under root.
func tree(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
		out = append(out, p)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type discard struct{ n int }

func (d *discard) Write(p []byte) (int, error) { d.n += len(p); return len(p), nil }

// panicReader fails the test if anything reads the body.
type panicReader struct{}

func (panicReader) Read([]byte) (int, error) { panic("request body read after a refused Enter") }

func TestReviewerRefusedWhileResettingChangesNothing(t *testing.T) {
	e := newReviewEnv(t)
	gate := &switchGate{closed: true}
	e.r.Gate = gate
	ctx := context.Background()

	if _, err := e.r.Approve(ctx, "p1", e.who, "cli", "ok"); !errors.Is(err, ErrResetting) {
		t.Errorf("Approve = %v, want ErrResetting", err)
	}
	if err := e.r.Reject(ctx, "p1", e.who, "cli", "no"); !errors.Is(err, ErrResetting) {
		t.Errorf("Reject = %v, want ErrResetting", err)
	}
	if err := e.r.ExpireHold(ctx, "p1", e.who, "cli", "stale"); !errors.Is(err, ErrResetting) {
		t.Errorf("ExpireHold = %v, want ErrResetting", err)
	}
	if _, err := e.r.Expire(ctx, time.Hour); !errors.Is(err, ErrResetting) {
		t.Errorf("Expire = %v, want ErrResetting", err)
	}

	wantVerdicts(t, e.verdicts(t))
	if st := e.holdState(t, "p1"); st != "pending" {
		t.Errorf("hold state = %q, want pending", st)
	}
	if n := len(e.forwards(t)); n != 0 {
		t.Errorf("%d outbox rows, want 0", n)
	}
	if !exists(e.hold.QuarantinePath) {
		t.Error("quarantine repo was removed by a refused decision")
	}

	// Once the gate opens the same call goes through.
	gate.setClosed(false)
	if _, err := e.r.Approve(ctx, "p1", e.who, "cli", "ok"); err != nil {
		t.Fatalf("Approve after the gate opened: %v", err)
	}
}

func TestApproveEntersTheGateExactlyOnce(t *testing.T) {
	e := newReviewEnv(t)
	gate := &switchGate{}
	e.r.Gate = gate
	res, err := e.r.Approve(context.Background(), "p1", e.who, "cli", "ok")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Forwarded() {
		t.Fatalf("result = %+v, want forwarded", res)
	}
	if gate.enters != 1 || gate.maxDepth != 1 {
		t.Errorf("Approve entered %d times (max depth %d), want exactly one, never nested", gate.enters, gate.maxDepth)
	}
}

func TestRetryRefusedWhileResettingTouchesNothing(t *testing.T) {
	p := &fakePusher{}
	g, db, logPath := newForwardGateway(t, p)
	releaseFailing(t, g, p, "p1", "refs/heads/main")
	before := mustForward(t, db, "p1")
	auditBefore := len(readAudit(t, logPath))

	gate := &switchGate{closed: true}
	ob := g.Outbox()
	ob.Gate = gate
	out, err := ob.Retry(context.Background(), RetryFilter{Now: later()})
	if !errors.Is(err, ErrResetting) || len(out) != 0 {
		t.Fatalf("Retry = %v, %v; want ErrResetting and no outcomes", out, err)
	}
	after := mustForward(t, db, "p1")
	if after.Attempts != before.Attempts || !after.NextAttemptAt.Equal(before.NextAttemptAt) || after.State != before.State {
		t.Errorf("row changed by a refused retry: before %+v after %+v", before, after)
	}
	if n := len(readAudit(t, logPath)); n != auditBefore {
		t.Errorf("audit grew from %d to %d entries on a refused retry", auditBefore, n)
	}
	if len(p.pushedRefs()) != 0 {
		t.Error("a refused retry attempted a push")
	}

	gate.setClosed(false)
	p.fail("refs/heads/main", nil)
	out, err = ob.Retry(context.Background(), RetryFilter{Now: later()})
	if err != nil || len(out) != 1 || out[0].Result != ResultForwarded {
		t.Fatalf("Retry after the gate opened = %+v, %v; want one forwarded", out, err)
	}
	if gate.enters != 1 || gate.maxDepth != 1 {
		t.Errorf("Retry entered %d times (depth %d), want once", gate.enters, gate.maxDepth)
	}
}
