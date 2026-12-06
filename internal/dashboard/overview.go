package dashboard

import (
	"log/slog"
	"sync"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
)

// The overview counts come from the audit log, not from process memory, so
// they survive a restart and include decisions made by other processes (the
// `gateway review` and `gateway retry` CLIs append to the same log).
//
// Push verdicts are written per ref, so one push can have several entries;
// the push's verdict is the strictest of them (block > hold > release), the
// same figure the Prometheus counter holds. Review decisions are written once
// per hold.

const (
	// pushMergeWindow is how long after its first verdict entry a push can
	// still be merged with later entries. One push's ref entries are written
	// within one hook run, so an hour is generous.
	pushMergeWindow = time.Hour
	// pushMapCap bounds the merge map.
	pushMapCap = 10000
	// longestWindow is the oldest window served; older buckets are dropped.
	longestWindow = 7 * 24 * time.Hour
)

// counts is one set of overview figures. It is also the JSON shape of a window.
type counts struct {
	Released int `json:"released"`
	Blocked  int `json:"blocked"`
	Held     int `json:"held"`
	Approved int `json:"approved"`
	Rejected int `json:"rejected"`
	Expired  int `json:"expired"`
}

func (c *counts) add(o counts) {
	c.Released += o.Released
	c.Blocked += o.Blocked
	c.Held += o.Held
	c.Approved += o.Approved
	c.Rejected += o.Rejected
	c.Expired += o.Expired
}

// bump adds delta to the figure for a push verdict ("release", "hold",
// "block").
func (c *counts) bump(verdict string, delta int) {
	switch verdict {
	case "release":
		c.Released += delta
	case "hold":
		c.Held += delta
	case "block":
		c.Blocked += delta
	}
}

// pushVerdictRank orders push verdicts by strictness; 0 means "not a push
// verdict".
func pushVerdictRank(v string) int {
	switch v {
	case "block":
		return 3
	case "hold":
		return 2
	case "release":
		return 1
	}
	return 0
}

// pushState is what is remembered of a push to merge its later ref entries.
type pushState struct {
	verdict string
	bucket  int64
	first   time.Time
	seq     uint64
}

type pushRef struct {
	id  string
	seq uint64
}

type overviewCounts struct {
	mu  sync.Mutex
	f   *audit.Follower
	log *slog.Logger

	buckets map[int64]*counts // unix seconds of the minute -> counts
	total   counts
	since   time.Time
	hasLog  bool

	pushes map[string]*pushState
	cap    int       // most pushes remembered for merging
	order  []pushRef // oldest first; stale refs (seq mismatch) are skipped
	head   int
	seq    uint64

	lastErr string // last error logged, so it is logged once
}

func newOverviewCounts(path string, log *slog.Logger) *overviewCounts {
	return &overviewCounts{
		f:       audit.NewFollower(path),
		log:     log,
		buckets: map[int64]*counts{},
		pushes:  map[string]*pushState{},
		cap:     pushMapCap,
	}
}

func minuteKey(t time.Time) int64 { return t.UTC().Truncate(time.Minute).Unix() }

func (o *overviewCounts) bucket(key int64) *counts {
	b := o.buckets[key]
	if b == nil {
		b = &counts{}
		o.buckets[key] = b
	}
	return b
}

// forget drops merge state older than the merge window before t. It depends
// only on log contents. The cap is enforced by makeRoom when a new push is
// inserted, never here, so a ref entry of a remembered push cannot evict it.
func (o *overviewCounts) forget(t time.Time) {
	o.evict(func(st *pushState) bool { return t.Sub(st.first) > pushMergeWindow })
}

// makeRoom forgets the oldest pushes until one more fits under the cap.
func (o *overviewCounts) makeRoom() {
	o.evict(func(*pushState) bool { return len(o.pushes) >= o.cap })
}

// evict pops pushes from the front of the queue (oldest first) while drop
// says so, skipping superseded queue refs.
func (o *overviewCounts) evict(drop func(*pushState) bool) {
	for o.head < len(o.order) {
		ref := o.order[o.head]
		st, live := o.pushes[ref.id]
		if live && st.seq != ref.seq {
			live = false // a newer entry for this id superseded the ref
		}
		if !live {
			o.head++
			continue
		}
		if drop(st) {
			delete(o.pushes, ref.id)
			o.head++
			continue
		}
		break
	}
	if o.head > 1024 && o.head*2 > len(o.order) {
		o.order = append([]pushRef(nil), o.order[o.head:]...)
		o.head = 0
	}
}

// apply folds one verified entry into the counts. Caller holds o.mu.
func (o *overviewCounts) apply(e audit.Entry) {
	if !o.hasLog {
		o.hasLog = true
		o.since = e.Time.UTC()
	}
	switch e.Verdict {
	case "release", "hold", "block":
		o.forget(e.Time)
		rank := pushVerdictRank(e.Verdict)
		st := o.pushes[e.PushID]
		if st == nil {
			o.makeRoom()
			key := minuteKey(e.Time)
			o.seq++
			o.pushes[e.PushID] = &pushState{verdict: e.Verdict, bucket: key, first: e.Time, seq: o.seq}
			o.order = append(o.order, pushRef{id: e.PushID, seq: o.seq})
			o.bucket(key).bump(e.Verdict, 1)
			o.total.bump(e.Verdict, 1)
			return
		}
		if rank > pushVerdictRank(st.verdict) {
			b := o.bucket(st.bucket)
			b.bump(st.verdict, -1)
			b.bump(e.Verdict, 1)
			o.total.bump(st.verdict, -1)
			o.total.bump(e.Verdict, 1)
			st.verdict = e.Verdict
		}
	case "approved", "rejected", "expired":
		b := o.bucket(minuteKey(e.Time))
		switch e.Verdict {
		case "approved":
			b.Approved++
			o.total.Approved++
		case "rejected":
			b.Rejected++
			o.total.Rejected++
		default:
			b.Expired++
			o.total.Expired++
		}
	}
}

// refresh folds in entries appended since the last call and reports whether
// the counted prefix is verified. Caller holds o.mu.
func (o *overviewCounts) refresh() error {
	_, err := o.f.Next(func(_ int, e audit.Entry) { o.apply(e) })
	return err
}

// overviewSnapshot is the audit-derived part of the response.
type overviewSnapshot struct {
	Since   *string
	Windows overviewWindows
	Intact  bool
}

type overviewWindows struct {
	H24 counts `json:"24h"`
	D7  counts `json:"7d"`
	All counts `json:"all"`
}

// snapshot reads new entries and returns the windows as of now. A failed read
// keeps what was counted and reports Intact false; the error is logged once
// per distinct error text.
func (o *overviewCounts) snapshot(now time.Time) overviewSnapshot {
	o.mu.Lock()
	defer o.mu.Unlock()

	intact := true
	if err := o.refresh(); err != nil {
		intact = false
		if msg := err.Error(); msg != o.lastErr {
			o.lastErr = msg
			o.log.Error("dashboard: overview audit log not intact; counting only the verified entries",
				"error", err, "entries_counted", o.f.Count())
		}
	} else {
		o.lastErr = ""
	}
	return o.render(now, intact)
}

// render sums the windows and prunes buckets past the longest window.
func (o *overviewCounts) render(now time.Time, intact bool) overviewSnapshot {
	cut24 := now.Add(-24 * time.Hour).Truncate(time.Minute).Unix()
	cut7 := now.Add(-longestWindow).Truncate(time.Minute).Unix()
	var w overviewWindows
	for key, b := range o.buckets {
		if key < cut7 {
			delete(o.buckets, key)
			continue
		}
		w.D7.add(*b)
		if key >= cut24 {
			w.H24.add(*b)
		}
	}
	w.All = o.total
	out := overviewSnapshot{Windows: w, Intact: intact}
	if o.hasLog {
		v := rfc3339(o.since)
		out.Since = &v
	}
	return out
}
