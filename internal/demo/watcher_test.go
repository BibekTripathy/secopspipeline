package demo

import (
	"bytes"
	"context"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"
)

// A callback's effect (ending sessions, say) can be seen by others while the
// callback runs, so the observation must be logged before callbacks run.
func TestWatcherLogsResetBeforeCallbacks(t *testing.T) {
	dir := t.TempDir()
	if err := storeEpoch(dir, "e1"); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	w := NewWatcher(dir, slog.New(slog.NewTextHandler(&logs, nil)))
	ran, logged := false, false
	w.OnReset(func(string) {
		ran = true
		logged = strings.Contains(logs.String(), "demo reset observed")
	})

	w.Check()
	if err := storeEpoch(dir, "e2"); err != nil {
		t.Fatal(err)
	}
	if !w.Check() {
		t.Fatal("Check did not observe the new epoch")
	}
	if !ran {
		t.Fatal("callback did not run")
	}
	if !logged {
		t.Errorf("callback ran before %q was logged; log = %q", "demo reset observed", logs.String())
	}
}

func TestWatcherFiresOncePerNewEpochInOrder(t *testing.T) {
	dir := t.TempDir()
	if err := storeEpoch(dir, "e1"); err != nil {
		t.Fatal(err)
	}
	w := NewWatcher(dir, nil)
	var got []string
	w.OnReset(func(e string) { got = append(got, "a:"+e) })
	w.OnReset(func(e string) { got = append(got, "b:"+e) })

	if w.Check() || len(got) != 0 {
		t.Fatalf("first Check fired %v; it must only record the starting epoch", got)
	}
	if w.Check() || len(got) != 0 {
		t.Fatalf("unchanged epoch fired %v", got)
	}
	if err := storeEpoch(dir, "e2"); err != nil {
		t.Fatal(err)
	}
	if !w.Check() {
		t.Fatal("Check did not observe the new epoch")
	}
	if w.Check() {
		t.Error("the same epoch fired twice")
	}
	if want := []string{"a:e2", "b:e2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("callbacks = %v, want %v", got, want)
	}
	if err := storeEpoch(dir, "e3"); err != nil {
		t.Fatal(err)
	}
	w.Check()
	if want := []string{"a:e2", "b:e2", "a:e3", "b:e3"}; !reflect.DeepEqual(got, want) {
		t.Errorf("callbacks = %v, want %v", got, want)
	}
}

func TestWatcherRunPollsUntilCancelled(t *testing.T) {
	dir := t.TempDir()
	if err := storeEpoch(dir, "e1"); err != nil {
		t.Fatal(err)
	}
	w := NewWatcher(dir, nil)
	seen := make(chan string, 4)
	w.OnReset(func(e string) { seen <- e })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx, 5*time.Millisecond); close(done) }()

	time.Sleep(20 * time.Millisecond)
	if err := storeEpoch(dir, "e2"); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-seen:
		if e != "e2" {
			t.Errorf("epoch = %q, want e2", e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not observe the new epoch")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not stop on cancel")
	}
}
