package dashboard

import (
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
)

var t0 = time.Date(2026, 6, 10, 12, 0, 30, 0, time.UTC)

func newTestCounts(t *testing.T) *overviewCounts {
	t.Helper()
	return newOverviewCounts(filepath.Join(t.TempDir(), "audit.jsonl"), slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func ev(push, verdict string, at time.Time) audit.Entry {
	return audit.Entry{Time: at, PushID: push, Verdict: verdict}
}

func (o *overviewCounts) applyAll(es ...audit.Entry) {
	for _, e := range es {
		o.apply(e)
	}
}

func TestOverviewPushMerging(t *testing.T) {
	at := t0
	for _, tc := range []struct {
		name string
		es   []audit.Entry
		want counts
	}{
		{"release then hold counts one hold", []audit.Entry{ev("p", "release", at), ev("p", "hold", at)}, counts{Held: 1}},
		{"hold then release stays held", []audit.Entry{ev("p", "hold", at), ev("p", "release", at)}, counts{Held: 1}},
		{"block wins over hold and release", []audit.Entry{
			ev("p", "release", at), ev("p", "hold", at), ev("p", "block", at), ev("p", "hold", at), ev("p", "release", at),
		}, counts{Blocked: 1}},
		{"equal verdicts count once", []audit.Entry{ev("p", "release", at), ev("p", "release", at), ev("p", "release", at)}, counts{Released: 1}},
		{"two pushes interleaved", []audit.Entry{
			ev("a", "release", at), ev("b", "hold", at), ev("a", "block", at), ev("b", "release", at), ev("c", "release", at),
		}, counts{Released: 1, Blocked: 1, Held: 1}},
		{"review decisions count once each", []audit.Entry{
			ev("p", "hold", at), ev("p", "approved", at), ev("q", "hold", at), ev("q", "rejected", at), ev("r", "hold", at), ev("r", "expired", at),
		}, counts{Held: 3, Approved: 1, Rejected: 1, Expired: 1}},
		{"forward events and unknown verdicts are not counted", []audit.Entry{
			ev("p", "release", at), ev("p", "forwarded", at), ev("p", "forward_failed", at), ev("p", "forward_abandoned", at), ev("p", "mystery", at),
		}, counts{Released: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := newTestCounts(t)
			o.applyAll(tc.es...)
			if o.total != tc.want {
				t.Errorf("all-time = %+v, want %+v", o.total, tc.want)
			}
			// The bucket total agrees with the all-time total.
			var sum counts
			for _, b := range o.buckets {
				sum.add(*b)
			}
			if sum != tc.want {
				t.Errorf("bucket sum = %+v, want %+v", sum, tc.want)
			}
		})
	}
}

// A stricter later entry moves the count in the bucket of the FIRST entry.
func TestOverviewMergeKeepsFirstBucket(t *testing.T) {
	o := newTestCounts(t)
	first := time.Date(2026, 6, 10, 11, 59, 50, 0, time.UTC)
	o.applyAll(ev("p", "release", first), ev("p", "hold", first.Add(20*time.Second))) // 12:00:10
	if b := o.buckets[minuteKey(first)]; b == nil || *b != (counts{Held: 1}) {
		t.Errorf("first minute = %v, want 1 held", b)
	}
	if b := o.buckets[minuteKey(first.Add(20*time.Second))]; b != nil {
		t.Errorf("the later minute got counts: %+v", *b)
	}
}

func TestOverviewWindowBoundaries(t *testing.T) {
	now := t0 // 12:00:30
	cut24 := time.Date(2026, 6, 9, 12, 0, 0, 0, time.UTC)
	cut7 := time.Date(2026, 6, 3, 12, 0, 0, 0, time.UTC)
	o := newTestCounts(t)
	o.applyAll(
		ev("in24-exact", "release", cut24),                    // exactly at the cutoff minute
		ev("in24-late", "release", cut24.Add(59*time.Second)), // same minute, later second
		ev("out24", "release", cut24.Add(-time.Second)),       // one minute before (11:59:59)
		ev("in7-exact", "block", cut7),                        // exactly at the 7d cutoff minute
		ev("out7", "block", cut7.Add(-time.Second)),           // just before it
		ev("old", "hold", cut7.Add(-30*24*time.Hour)),         // all-time only
		ev("new", "hold", now),                                // in every window
		ev("rev-in", "approved", cut24),                       // review decisions window the same way
		ev("rev-out", "approved", cut24.Add(-time.Second)),
	)
	s := o.render(now, true)
	if want := (counts{Released: 2, Held: 1, Approved: 1}); s.Windows.H24 != want {
		t.Errorf("24h = %+v, want %+v", s.Windows.H24, want)
	}
	if want := (counts{Released: 3, Blocked: 1, Held: 1, Approved: 2}); s.Windows.D7 != want {
		t.Errorf("7d = %+v, want %+v", s.Windows.D7, want)
	}
	if want := (counts{Released: 3, Blocked: 2, Held: 2, Approved: 2}); s.Windows.All != want {
		t.Errorf("all = %+v, want %+v", s.Windows.All, want)
	}
}

func TestOverviewPruningBucketsKeepsAllTime(t *testing.T) {
	o := newTestCounts(t)
	for i := 0; i < 30; i++ {
		o.apply(ev(fmt.Sprint("p", i), "release", t0.Add(-time.Duration(i)*24*time.Hour)))
	}
	if len(o.buckets) != 30 {
		t.Fatalf("buckets = %d, want 30", len(o.buckets))
	}
	first := o.render(t0, true)
	// 7d cutoff is 2026-06-03 12:00; days 0..7 are in (8 entries), older are dropped.
	if len(o.buckets) != 8 {
		t.Errorf("buckets after render = %d, want 8", len(o.buckets))
	}
	second := o.render(t0, true)
	if first.Windows != second.Windows {
		t.Errorf("pruning changed a result: %+v then %+v", first.Windows, second.Windows)
	}
	if first.Windows.All.Released != 30 || first.Windows.D7.Released != 8 || first.Windows.H24.Released != 2 {
		t.Errorf("windows = %+v", first.Windows)
	}
}

func TestOverviewMapPruningDoesNotChangeOnePushWithinTheHour(t *testing.T) {
	o := newTestCounts(t)
	// Push "x" writes entries across 50 minutes while 3000 other pushes pass.
	o.apply(ev("x", "release", t0))
	for i := 0; i < 3000; i++ {
		o.apply(ev(fmt.Sprint("other", i), "release", t0.Add(time.Duration(i)*time.Second)))
	}
	o.apply(ev("x", "hold", t0.Add(50*time.Minute)))
	o.apply(ev("x", "release", t0.Add(55*time.Minute)))
	if want := (counts{Released: 3000, Held: 1}); o.total != want {
		t.Errorf("all-time = %+v, want %+v", o.total, want)
	}
	if b := o.buckets[minuteKey(t0)]; b == nil || b.Held != 1 {
		t.Errorf("hold not moved into the first bucket: %+v", b)
	}
}

func TestOverviewPushForgottenAfterAnHour(t *testing.T) {
	o := newTestCounts(t)
	o.apply(ev("x", "release", t0))
	// A later push entry more than an hour on makes the state of x forgotten,
	// so a straggler for x counts as a new push. This is deterministic: it
	// depends on log times only.
	o.apply(ev("y", "release", t0.Add(61*time.Minute)))
	if _, ok := o.pushes["x"]; ok {
		t.Fatal("x was not forgotten")
	}
	o.apply(ev("x", "hold", t0.Add(62*time.Minute)))
	if want := (counts{Released: 2, Held: 1}); o.total != want {
		t.Errorf("all-time = %+v, want %+v", o.total, want)
	}
}

func TestOverviewPushMapCap(t *testing.T) {
	o := newTestCounts(t)
	n := pushMapCap + 500
	for i := 0; i < n; i++ {
		o.apply(ev(fmt.Sprint("p", i), "release", t0))
	}
	if len(o.pushes) > pushMapCap {
		t.Errorf("push map = %d, want at most %d", len(o.pushes), pushMapCap)
	}
	// The oldest are forgotten first: the newest push still merges, the first does not.
	o.apply(ev(fmt.Sprint("p", n-1), "hold", t0))
	if want := (counts{Released: n - 1, Held: 1}); o.total != want {
		t.Errorf("after merging the newest push: %+v, want %+v", o.total, want)
	}
	o.apply(ev("p0", "hold", t0)) // forgotten: counts as a new push
	if want := (counts{Released: n - 1, Held: 2}); o.total != want {
		t.Errorf("after the forgotten push: %+v, want %+v", o.total, want)
	}
}

// Reading the log in pieces, with a request between appends, gives exactly the
// counts of one replay of the whole file.
func TestOverviewIncrementalEqualsReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	incr := newOverviewCounts(path, quiet)

	verdicts := []string{"release", "hold", "block", "approved", "release", "rejected", "forwarded", "hold", "expired"}
	appended := 0
	for round := 0; round < 40; round++ {
		for k := 0; k < round%5; k++ { // 0..4 entries per round, some rounds none
			i := appended
			appended++
			at := t0.Add(-time.Duration(i*i%97) * time.Hour).Add(time.Duration(i) * 13 * time.Second)
			e := audit.Entry{Time: at.UTC(), PushID: fmt.Sprint("push", i%11), Verdict: verdicts[i%len(verdicts)]}
			if _, err := log.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		got := incr.snapshot(t0)
		if !got.Intact {
			t.Fatalf("round %d: not intact", round)
		}
		full := newOverviewCounts(path, quiet)
		want := full.snapshot(t0)
		if got.Windows != want.Windows || fmt.Sprint(deref(got.Since)) != fmt.Sprint(deref(want.Since)) {
			t.Fatalf("round %d: incremental %+v (since %v), replay %+v (since %v)",
				round, got.Windows, deref(got.Since), want.Windows, deref(want.Since))
		}
		if incr.total != full.total {
			t.Fatalf("round %d: totals differ: %+v vs %+v", round, incr.total, full.total)
		}
	}
	if appended == 0 {
		t.Fatal("test appended nothing")
	}
}

func deref(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}

// With the push map full, a further ref entry of a push already in it must
// merge into it, never evict it and count as a new push.
func TestOverviewFullMapMergesExistingPush(t *testing.T) {
	run := func(cap int) *overviewCounts {
		o := newTestCounts(t)
		o.cap = cap
		o.applyAll(
			ev("p1", "hold", t0), ev("p2", "release", t0), ev("p3", "release", t0),
			ev("p1", "hold", t0.Add(time.Second)),  // same verdict, the oldest push
			ev("p1", "block", t0.Add(time.Second)), // stricter
		)
		return o
	}
	capped, uncapped := run(3), run(1000)
	if want := (counts{Released: 2, Blocked: 1}); capped.total != want {
		t.Errorf("capped totals = %+v, want %+v", capped.total, want)
	}
	if capped.total != uncapped.total {
		t.Errorf("capped %+v differs from uncapped %+v", capped.total, uncapped.total)
	}
	if len(capped.pushes) != 3 {
		t.Errorf("pushes = %d, want 3", len(capped.pushes))
	}
}

func TestOverviewFullMapForgetsOldestForNewPush(t *testing.T) {
	o := newTestCounts(t)
	o.cap = 3
	o.applyAll(ev("p1", "hold", t0), ev("p2", "release", t0), ev("p3", "release", t0))
	o.apply(ev("p4", "block", t0)) // new push, map full: p1 is forgotten
	if _, ok := o.pushes["p1"]; ok || len(o.pushes) != 3 {
		t.Errorf("pushes = %d, p1 present = %v; want 3 and p1 forgotten", len(o.pushes), ok)
	}
	if want := (counts{Released: 2, Blocked: 1, Held: 1}); o.total != want {
		t.Errorf("totals = %+v, want %+v", o.total, want)
	}
	o.apply(ev("p2", "hold", t0)) // existing push still merges
	if want := (counts{Released: 1, Blocked: 1, Held: 2}); o.total != want {
		t.Errorf("after merging p2: %+v, want %+v", o.total, want)
	}
}
