package demo

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const gateHelperEnv = "DEMO_GATE_HELPER_DIR"

// TestGateHelperProcess is not a test: it is the child process of
// TestGateCrossProcess. It takes the shared lock, reports, and holds it until
// its stdin closes.
func TestGateHelperProcess(t *testing.T) {
	dir := os.Getenv(gateHelperEnv)
	if dir == "" {
		t.Skip("helper for the cross-process gate test")
	}
	release, err := NewGate(dir, time.Minute).Enter()
	if err != nil {
		os.Stdout.WriteString("error: " + err.Error() + "\n")
		os.Exit(1)
	}
	os.Stdout.WriteString("held\n")
	buf := make([]byte, 1)
	os.Stdin.Read(buf) // returns at EOF when the parent closes the pipe
	release()
	os.Exit(0)
}

func newGate(t *testing.T) (*Gate, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "demo")
	return NewGate(dir, time.Minute), dir
}

func TestGateConcurrentEnter(t *testing.T) {
	g, _ := newGate(t)
	const n = 32
	var wg sync.WaitGroup
	rels := make([]func(), n)
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rels[i], errs[i] = g.Enter()
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("Enter %d: %v", i, err)
		}
	}
	// Releasing one holder (twice) must not release the others.
	rels[0]()
	rels[0]()
	ctx := context.Background()
	if _, err := g.Exclusive(ctx, 150*time.Millisecond); err == nil {
		t.Fatal("Exclusive succeeded while 31 shared holders remain")
	}
	for _, r := range rels {
		r()
	}
	r, err := g.Exclusive(ctx, time.Second)
	if err != nil {
		t.Fatalf("Exclusive after all released: %v", err)
	}
	r()
}

func TestGateExclusiveWaitsForShared(t *testing.T) {
	g, dir := newGate(t)
	rel, err := g.Enter()
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		release func()
		err     error
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		r, err := g.Exclusive(context.Background(), 5*time.Second)
		done <- result{r, err}
	}()
	select {
	case <-done:
		t.Fatal("Exclusive returned while a shared lock was held")
	case <-time.After(300 * time.Millisecond):
	}
	// While waiting, the marker is up and new work is turned away.
	if _, err := os.Stat(filepath.Join(dir, markerFile)); err != nil {
		t.Errorf("marker missing while Exclusive waits: %v", err)
	}
	if _, err := g.Enter(); !errors.Is(err, ErrResetting) {
		t.Errorf("Enter while a reset waits = %v, want ErrResetting", err)
	}
	rel()
	var r result
	select {
	case r = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Exclusive did not proceed after release")
	}
	if r.err != nil {
		t.Fatal(r.err)
	}
	if time.Since(start) < 300*time.Millisecond {
		t.Error("Exclusive did not wait")
	}
	r.release()
}

func TestGateEnterDuringExclusive(t *testing.T) {
	g, dir := newGate(t)
	rel, err := g.Exclusive(context.Background(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Enter(); !errors.Is(err, ErrResetting) {
		t.Fatalf("Enter during Exclusive = %v, want ErrResetting", err)
	}
	rel()
	rel() // idempotent
	if _, err := os.Stat(filepath.Join(dir, markerFile)); !os.IsNotExist(err) {
		t.Errorf("marker still present after release: %v", err)
	}
	r, err := g.Enter()
	if err != nil {
		t.Fatalf("Enter after release: %v", err)
	}
	r()
}

func TestGateExclusiveTimesOut(t *testing.T) {
	g, dir := newGate(t)
	rel, err := g.Enter()
	if err != nil {
		t.Fatal(err)
	}
	defer rel()
	_, err = g.Exclusive(context.Background(), 200*time.Millisecond)
	if err == nil {
		t.Fatal("Exclusive succeeded while a shared lock was held")
	}
	for _, want := range []string{"in-flight pushes did not finish within 200ms", "nothing was reset"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, markerFile)); !os.IsNotExist(err) {
		t.Errorf("marker not removed after timeout: %v", err)
	}
	// Work already in flight is unaffected, and new work is accepted again.
	r2, err := g.Enter()
	if err != nil {
		t.Errorf("Enter after a timed-out Exclusive: %v", err)
	} else {
		r2()
	}
}

func TestGateExclusiveHonoursContext(t *testing.T) {
	g, dir := newGate(t)
	rel, _ := g.Enter()
	defer rel()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := g.Exclusive(ctx, time.Minute); err == nil {
		t.Fatal("Exclusive succeeded")
	}
	if time.Since(start) > 5*time.Second {
		t.Error("Exclusive ignored the context")
	}
	if _, err := os.Stat(filepath.Join(dir, markerFile)); !os.IsNotExist(err) {
		t.Errorf("marker not removed: %v", err)
	}
}

func TestGateStaleMarkerIgnored(t *testing.T) {
	g, dir := newGate(t)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, markerFile)
	if err := os.WriteFile(marker, []byte("2020-01-01T00:00:00Z pid=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// A fresh marker with no exclusive lock held: a reset is waiting.
	if _, err := g.Enter(); !errors.Is(err, ErrResetting) {
		t.Fatalf("Enter with a fresh marker = %v, want ErrResetting", err)
	}
	// An old one (a crashed reset) is ignored.
	old := time.Now().Add(-(g.wait + markerGrace + time.Second))
	if err := os.Chtimes(marker, old, old); err != nil {
		t.Fatal(err)
	}
	r, err := g.Enter()
	if err != nil {
		t.Fatalf("Enter with a stale marker: %v", err)
	}
	r()
	// Exclusive overwrites a stale marker and proceeds.
	rel, err := g.Exclusive(context.Background(), time.Second)
	if err != nil {
		t.Fatalf("Exclusive over a stale marker: %v", err)
	}
	rel()
}

func TestGateCrossProcess(t *testing.T) {
	g, dir := newGate(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestGateHelperProcess$")
	cmd.Env = append(os.Environ(), gateHelperEnv+"="+dir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close(); cmd.Wait() })
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "held" {
		t.Fatalf("helper said %q (%v), want held", line, err)
	}

	done := make(chan error, 1)
	var release func()
	go func() {
		var err error
		release, err = g.Exclusive(context.Background(), 10*time.Second)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("Exclusive returned while another process held the lock: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	stdin.Close()
	cmd.Wait()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Exclusive after the helper exited: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Exclusive did not proceed after the helper exited")
	}
	release()
}
