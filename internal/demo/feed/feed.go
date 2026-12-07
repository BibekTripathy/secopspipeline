// Package feed turns the audit log into a public, redacted stream of verdict
// events for the demo landing page.
//
// An event carries four things and nothing else: a type, the sorted ids of
// the rules that fired, severity counts and the time. Everything else an
// audit entry holds (repo, ref, actor, reasons, notes, push id) never leaves
// this package. Rule ids and severities come from the push's SARIF report,
// not from the audit entry, and only ids the scanners in this binary can
// emit are kept.
package feed

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/demo"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
)

// ErrClosed is returned by Subscribe after Close.
var ErrClosed = errors.New("feed closed")

// fallbackTag is the epoch tag used when no demo epoch can be read.
const fallbackTag = "00000000"

// Event is the wire payload: exactly these four keys.
type Event struct {
	Type     string         `json:"type"`
	Rules    []string       `json:"rules"`
	Severity map[string]int `json:"severity"`
	Time     time.Time      `json:"time"`
}

// Message is one server-sent event. Event is "" for a normal event (SSE's
// default "message") or "reset"; Data is the JSON payload, nil for reset.
type Message struct {
	ID, Event string
	Data      []byte
}

// Options configures a Feed. Zero values take the documented defaults.
type Options struct {
	AuditLog   string        // path of the audit log
	ReportsDir string        // where <pushID>.sarif.json reports are written
	EpochDir   string        // demo dir, for demo.ReadEpoch
	Poll       time.Duration // default 500ms
	ReportWait time.Duration // default 2s: how long an event waits for its report
	Grace      time.Duration // default 5s: how long an unexplained audit break may wait for a reset before it counts as tampering
	Ring       int           // default 200
	Replay     int           // default 20
	SubBuffer  int           // default 32

	KnownRule func(id string) bool          // default KnownRuleID
	Guard     func(payload []byte) []string // default gateway.NewResponseScanner().Rules
	Log       *slog.Logger
	Now       func() time.Time // for tests
}

// verdictTypes maps audit verdicts to event types. Every other verdict
// (forwarded, forward failures, demo-reset, unknown) produces no event.
var verdictTypes = map[string]string{
	"release":  "released",
	"block":    "blocked",
	"hold":     "held",
	"approved": "approved",
	"rejected": "rejected",
	"expired":  "expired",
}

// pending is an event waiting for its SARIF report.
type pending struct {
	seq    int
	typ    string
	pushID string
	at     time.Time // the audit entry's time
	seen   time.Time // when the feed first saw it
}

type ringMsg struct {
	seq int
	msg Message
}

// Feed polls the audit log and broadcasts events to subscribers.
type Feed struct {
	o   Options
	log *slog.Logger

	// pollMu serialises everything that touches the follower and the pending
	// queue: Run's polls and Reset.
	pollMu      sync.Mutex
	fol         *audit.Follower
	queue       []pending
	epoch       string // full epoch the tag was taken from
	brokenAt    string // "" while healthy; else condPending, condRestart or condTamper
	brokenErr   error
	brokenSince time.Time
	lastWarn    string // last non-sticky read problem logged

	// mu guards what subscribers see: tag, ring, subs, closed. It is never
	// held across I/O, and publishing under it never blocks.
	mu      sync.Mutex
	tag     string
	ring    []ringMsg
	lastSeq int
	subs    map[*Sub]struct{}
	closed  bool

	warnedEpoch atomic.Bool
	done        chan struct{}
	closeOnce   sync.Once
}

// New builds a Feed. It does not start polling; call Run.
func New(o Options) (*Feed, error) {
	if o.AuditLog == "" || o.ReportsDir == "" {
		return nil, errors.New("feed: AuditLog and ReportsDir are required")
	}
	if o.Poll <= 0 {
		o.Poll = 500 * time.Millisecond
	}
	if o.ReportWait <= 0 {
		o.ReportWait = 2 * time.Second
	}
	if o.Grace <= 0 {
		o.Grace = 5 * time.Second
	}
	if o.Ring <= 0 {
		o.Ring = 200
	}
	if o.Replay <= 0 {
		o.Replay = 20
	}
	if o.SubBuffer <= 0 {
		o.SubBuffer = 32
	}
	if o.KnownRule == nil {
		o.KnownRule = KnownRuleID
	}
	if o.Guard == nil {
		o.Guard = gateway.NewResponseScanner().Rules
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	f := &Feed{o: o, log: o.Log, subs: map[*Sub]struct{}{}, done: make(chan struct{})}
	if f.log == nil {
		f.log = slog.New(slog.DiscardHandler)
	}
	f.fol = audit.NewFollower(o.AuditLog)
	f.epoch, f.tag = f.readTag()
	return f, nil
}

// readTag returns the current epoch and the SSE tag derived from it: the
// first 8 hex characters, or a fixed tag when the epoch is unavailable.
func (f *Feed) readTag() (epoch, tag string) {
	e, err := demo.ReadEpoch(f.o.EpochDir)
	if err != nil || !validEpoch(e) {
		if f.warnedEpoch.CompareAndSwap(false, true) {
			f.log.Warn("demo epoch unavailable; feed ids use a fixed tag", "error", err)
		}
		return e, fallbackTag
	}
	return e, e[:8]
}

func validEpoch(e string) bool {
	if len(e) < 8 {
		return false
	}
	for _, c := range e[:8] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Run polls the audit log until ctx ends or Close is called.
func (f *Feed) Run(ctx context.Context) {
	t := time.NewTicker(f.o.Poll)
	defer t.Stop()
	for {
		f.poll()
		select {
		case <-ctx.Done():
			return
		case <-f.done:
			return
		case <-t.C:
		}
	}
}

// Close stops Run and closes every subscriber. It is idempotent.
func (f *Feed) Close() {
	f.closeOnce.Do(func() { close(f.done) })
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	for s := range f.subs {
		delete(f.subs, s)
		close(s.ch)
	}
}

// Reset starts the feed over after a demo reset: a new follower reading the
// new chain from its start, a new epoch tag, an empty ring, and a `reset`
// message to every subscriber. Run it from Watcher.OnReset.
func (f *Feed) Reset() {
	f.pollMu.Lock()
	defer f.pollMu.Unlock()
	if f.brokenAt == condPending {
		f.log.Info("audit log restarted; waiting for demo reset")
	}
	f.fol = audit.NewFollower(f.o.AuditLog)
	f.queue = nil
	f.brokenAt, f.lastWarn, f.brokenErr = "", "", nil
	epoch, tag := f.readTag()
	f.epoch = epoch

	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return
	}
	f.tag = tag
	f.ring = nil
	f.lastSeq = 0
	m := Message{ID: tag + ".0", Event: "reset"}
	for s := range f.subs {
		f.send(s, m)
	}
}

const (
	condPending = "pending"
	condRestart = "restart"
	condTamper  = "tamper"
)

// poll reads new audit entries once and publishes whatever is ready.
func (f *Feed) poll() {
	f.pollMu.Lock()
	defer f.pollMu.Unlock()

	if f.brokenAt == condPending {
		f.recheckBroken()
	}
	if f.brokenAt == "" {
		now := f.o.Now()
		_, err := f.fol.Next(func(seq int, e audit.Entry) {
			typ, ok := verdictTypes[e.Verdict]
			if !ok {
				return
			}
			f.queue = append(f.queue, pending{seq: seq, typ: typ, pushID: e.PushID, at: e.Time, seen: now})
		})
		switch {
		case err == nil:
			f.lastWarn = ""
		case f.fol.Err() != nil:
			f.markBroken(err)
		case errors.Is(err, fs.ErrNotExist):
			f.log.Debug("audit log not there yet")
		default:
			// Not sticky: say it once per distinct problem, not every poll.
			if msg := err.Error(); msg != f.lastWarn {
				f.lastWarn = msg
				f.log.Warn("audit log read failed; will retry", "error", err)
			}
		}
	}
	f.drain()
}

// markBroken classifies a sticky follower error. A shrunk or replaced log is
// what a demo reset looks like: logged once at info, then the feed waits for
// Reset. Any other break (chain, hash, parse, rewrite in place) may still be a
// reset caught before the new epoch is stored, so it is held pending for the
// grace period; see recheckBroken.
func (f *Feed) markBroken(err error) {
	if errors.Is(err, audit.ErrLogShrank) || errors.Is(err, audit.ErrLogReplaced) || f.epochMoved() {
		f.brokenAt = condRestart
		f.log.Info("audit log restarted; waiting for demo reset")
		return
	}
	f.brokenAt, f.brokenErr, f.brokenSince = condPending, err, f.o.Now()
}

// recheckBroken resolves a pending break: the epoch moving means it was a
// reset (info, once); the grace period running out with the same epoch means
// tampering (error, once). The feed publishes nothing either way.
func (f *Feed) recheckBroken() {
	switch {
	case f.epochMoved():
		f.brokenAt, f.brokenErr = condRestart, nil
		f.log.Info("audit log restarted; waiting for demo reset")
	case f.o.Now().Sub(f.brokenSince) >= f.o.Grace:
		f.brokenAt = condTamper
		f.log.Error("audit log failed verification; the feed stops until the next demo reset", "error", f.brokenErr)
	}
}

func (f *Feed) epochMoved() bool {
	e, err := demo.ReadEpoch(f.o.EpochDir)
	return err == nil && e != f.epoch
}

// drain publishes queued events in order, stopping at the first one still
// waiting for its report.
func (f *Feed) drain() {
	for len(f.queue) > 0 {
		p := f.queue[0]
		rules, sev, st := readReport(f.o.ReportsDir, p.pushID, f.o.KnownRule)
		if st == reportMissing && f.o.Now().Sub(p.seen) < f.o.ReportWait {
			return
		}
		f.queue = f.queue[1:]
		if st != reportReady {
			rules, sev = nil, nil
		}
		f.publish(p, rules, sev)
	}
	f.queue = nil
}

func (f *Feed) publish(p pending, rules []string, sev map[string]int) {
	if rules == nil {
		rules = []string{}
	}
	if sev == nil {
		sev = map[string]int{}
	}
	data, err := json.Marshal(Event{Type: p.typ, Rules: rules, Severity: sev, Time: p.at.UTC().Truncate(time.Second)})
	if err != nil {
		f.log.Error("feed event not encoded", "seq", p.seq)
		return
	}
	if hit := f.o.Guard(data); len(hit) > 0 {
		f.log.Error("feed event dropped by the credential guard", "seq", p.seq, "rules", hit)
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return
	}
	m := Message{ID: f.tag + "." + strconv.Itoa(p.seq), Data: data}
	f.ring = append(f.ring, ringMsg{seq: p.seq, msg: m})
	if over := len(f.ring) - f.o.Ring; over > 0 {
		f.ring = append([]ringMsg(nil), f.ring[over:]...)
	}
	f.lastSeq = p.seq
	for s := range f.subs {
		f.send(s, m)
	}
}

// send delivers m without blocking; a subscriber whose buffer is full is
// dropped. The caller holds f.mu.
func (f *Feed) send(s *Sub, m Message) {
	select {
	case s.ch <- m:
	default:
		s.dropped.Store(true)
		delete(f.subs, s)
		close(s.ch)
	}
}

// Sub is one subscription.
type Sub struct {
	f       *Feed
	ch      chan Message
	replay  []Message
	dropped atomic.Bool
}

// Replay is what to send first; it was computed atomically with registration.
func (s *Sub) Replay() []Message { return s.replay }

// C delivers live messages. It is closed when the subscriber is dropped, on
// Close, and on Unsubscribe.
func (s *Sub) C() <-chan Message { return s.ch }

// Dropped reports whether the subscription was closed for falling behind.
func (s *Sub) Dropped() bool { return s.dropped.Load() }

// Unsubscribe ends the subscription. It is idempotent.
func (s *Sub) Unsubscribe() {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if _, ok := s.f.subs[s]; ok {
		delete(s.f.subs, s)
		close(s.ch)
	}
}

// Subscribers is the number of live subscriptions.
func (f *Feed) Subscribers() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.subs)
}

// Subscribe registers a subscriber and computes its replay under the same
// lock that publishing takes, so no event falls between replay and live.
func (f *Feed) Subscribe(lastEventID string) (*Sub, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil, ErrClosed
	}
	s := &Sub{f: f, ch: make(chan Message, f.o.SubBuffer)}
	s.replay = f.replayFor(lastEventID)
	f.subs[s] = struct{}{}
	return s, nil
}

// replayFor computes the replay for a Last-Event-ID. The caller holds f.mu.
func (f *Feed) replayFor(last string) []Message {
	tail := func(from int) []Message {
		out := make([]Message, 0, len(f.ring)-from)
		for _, r := range f.ring[from:] {
			out = append(out, r.msg)
		}
		return out
	}
	lastN := func() []Message {
		from := len(f.ring) - f.o.Replay
		if from < 0 {
			from = 0
		}
		return tail(from)
	}
	if last == "" {
		return lastN()
	}
	if n, ok := f.parseID(last); ok {
		lo := 0
		if len(f.ring) > 0 {
			lo = f.ring[0].seq - 1
		}
		if n >= lo && n <= f.lastSeq {
			i := 0
			for i < len(f.ring) && f.ring[i].seq <= n {
				i++
			}
			return tail(i)
		}
	}
	return append([]Message{{ID: f.tag + ".0", Event: "reset"}}, lastN()...)
}

// parseID parses "<tag>.<n>" and accepts it only for the current tag.
func (f *Feed) parseID(id string) (int, bool) {
	tag, num, ok := strings.Cut(id, ".")
	if !ok || tag != f.tag || num == "" || len(num) > 9 {
		return 0, false
	}
	for _, c := range num {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(num)
	if err != nil {
		return 0, false
	}
	return n, true
}
