package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// The hash chain cannot show that the newest entries were deleted, or that the
// whole file was rewritten with recomputed hashes: both leave a chain that
// verifies. Anchoring fixes that by periodically publishing the head of the
// log to a place the gateway's operators cannot rewrite. Verify can then
// check the log against what was published.

// Anchor identifies the head of the log at a moment in time. Seq is the
// 1-based position of the head entry (the entry count): Entry has no sequence
// number of its own, and position plus hash is enough to detect truncation
// (no entry at Seq) and rewriting (a different hash at Seq).
type Anchor struct {
	Seq  int       `json:"seq"`
	Hash string    `json:"hash"`
	Time time.Time `json:"time"`
}

// Sink receives anchors. It is kept to one method so a sink for a bucket with
// object lock, or any other write-once store, can be added without touching
// the Anchorer.
type Sink interface {
	Publish(ctx context.Context, a Anchor) error
}

// AnchorMessage is the slog message the log sink uses, and the one
// ParseAnchors looks for in exported logs.
const AnchorMessage = "audit anchor"

// LogSink publishes anchors as structured log lines. Operators already ship
// gateway logs to a SIEM or syslog whose retention the gateway cannot
// shorten, so the log stream doubles as the anchor store.
type LogSink struct{ Logger *slog.Logger }

// Publish logs the anchor. The time attribute is "anchor_time", not "time":
// slog's JSON and text handlers already emit the record time under "time", and
// a second key of that name would be ambiguous.
func (s LogSink) Publish(ctx context.Context, a Anchor) error {
	s.Logger.LogAttrs(ctx, slog.LevelInfo, AnchorMessage,
		slog.Int("seq", a.Seq),
		slog.String("hash", a.Hash),
		slog.Time("anchor_time", a.Time),
	)
	return nil
}

// Head returns the entry count and the hash of the newest entry (GenesisHash
// and 0 for an empty log). It takes the file lock and repairs a torn tail
// first, exactly as Append does, so it reports what the next Append would
// chain from even if another process (serve, retry, review) wrote last.
func (l *Log) Head() (seq int, hash string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if err := syscall.Flock(int(l.f.Fd()), syscall.LOCK_EX); err != nil {
		return 0, "", fmt.Errorf("lock audit log: %w", err)
	}
	defer syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)

	hash, err = l.tail()
	if err != nil {
		return 0, "", err
	}
	// Entries are one line each, so counting non-empty lines counts entries
	// without parsing them (blank lines are skipped, as Verify skips them, so
	// positions agree).
	if _, err := l.f.Seek(0, io.SeekStart); err != nil {
		return 0, "", fmt.Errorf("read audit log: %w", err)
	}
	buf := make([]byte, 64*1024)
	lineLen := 0
	for {
		n, rerr := l.f.Read(buf)
		for _, b := range buf[:n] {
			if b != '\n' {
				lineLen++
				continue
			}
			if lineLen > 0 {
				seq++
			}
			lineLen = 0
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return 0, "", fmt.Errorf("read audit log: %w", rerr)
		}
	}
	return seq, hash, nil
}

// Anchorer publishes the log head to a Sink whenever it has changed.
type Anchorer struct {
	log  *Log
	sink Sink
	logr *slog.Logger
	now  func() time.Time

	mu       sync.Mutex
	lastSeq  int
	lastHash string
}

// NewAnchorer returns an Anchorer for log. Failures are logged to logr.
func NewAnchorer(log *Log, sink Sink, logr *slog.Logger) *Anchorer {
	return &Anchorer{log: log, sink: sink, logr: logr, now: func() time.Time { return time.Now().UTC() }}
}

// Tick publishes the current head unless it is unchanged since the last
// successful publish (or the log is empty, which has nothing to anchor). The
// head is read from disk, not counted in memory, because other processes
// append too. A failed publish is not remembered, so the next Tick retries.
func (a *Anchorer) Tick(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	seq, hash, err := a.log.Head()
	if err != nil {
		return fmt.Errorf("read audit head: %w", err)
	}
	if seq == 0 || (seq == a.lastSeq && hash == a.lastHash) {
		return nil
	}
	if err := a.sink.Publish(ctx, Anchor{Seq: seq, Hash: hash, Time: a.now()}); err != nil {
		return fmt.Errorf("publish audit anchor: %w", err)
	}
	a.lastSeq, a.lastHash = seq, hash
	return nil
}

// Run anchors once immediately and then every interval until ctx is done. It
// never returns an error: anchoring is a monitoring aid and must not affect
// pushes, so failures are logged and retried on the next tick. The caller
// anchors once more at shutdown with Tick, after in-flight pushes have
// finished, since ctx is already cancelled by then.
func (a *Anchorer) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := a.Tick(ctx); err != nil {
			a.logr.Warn("audit anchoring failed; will retry", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ParseAnchors extracts anchors from r. It accepts raw Anchor JSON lines, slog
// JSON lines whose msg is AnchorMessage, and slog text lines with that msg;
// every other line is ignored, so a whole exported log file can be passed.
func ParseAnchors(r io.Reader) ([]Anchor, error) {
	var out []Anchor
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		if a, ok := parseAnchorLine(sc.Bytes()); ok {
			out = append(out, a)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read anchors: %w", err)
	}
	return out, nil
}

var (
	textMsg  = regexp.MustCompile(`\bmsg="?audit anchor"?(\s|$)`)
	textSeq  = regexp.MustCompile(`\bseq=(\d+)\b`)
	textHash = regexp.MustCompile(`\bhash=([0-9a-f]{64})\b`)
	textTime = regexp.MustCompile(`\banchor_time=("[^"]*"|\S+)`)
)

func parseAnchorLine(line []byte) (Anchor, bool) {
	var a Anchor
	if len(line) > 0 && line[0] == '{' {
		var raw struct {
			Msg        *string   `json:"msg"`
			Seq        int       `json:"seq"`
			Hash       string    `json:"hash"`
			Time       time.Time `json:"time"`
			AnchorTime time.Time `json:"anchor_time"`
		}
		if json.Unmarshal(line, &raw) != nil {
			return a, false
		}
		// A raw Anchor has no msg; a slog line must carry ours. In a slog
		// line "time" is the record time, so prefer anchor_time.
		if raw.Msg != nil && *raw.Msg != AnchorMessage {
			return a, false
		}
		a = Anchor{Seq: raw.Seq, Hash: raw.Hash, Time: raw.Time}
		if !raw.AnchorTime.IsZero() {
			a.Time = raw.AnchorTime
		}
	} else if textMsg.Match(line) {
		s, h := textSeq.FindSubmatch(line), textHash.FindSubmatch(line)
		if s == nil || h == nil {
			return a, false
		}
		a.Seq, _ = strconv.Atoi(string(s[1]))
		a.Hash = string(h[1])
		if t := textTime.FindSubmatch(line); t != nil {
			a.Time, _ = time.Parse(time.RFC3339Nano, string(trimQuotes(t[1])))
		}
	} else {
		return a, false
	}
	if a.Seq < 1 || len(a.Hash) != 64 {
		return a, false
	}
	return a, true
}

func trimQuotes(b []byte) []byte {
	if len(b) >= 2 && b[0] == '"' && b[len(b)-1] == '"' {
		return b[1 : len(b)-1]
	}
	return b
}

// AnchorReport is the outcome of VerifyAnchors.
type AnchorReport struct {
	// Entries is the number of entries in the (intact) log.
	Entries int
	// Checked is how many anchors were compared against the log.
	Checked int
	// Latest is the anchor with the highest Seq, or nil if there were none.
	// Entries after Latest.Seq are not covered by any anchor.
	Latest *Anchor
	// Problems holds one message per anchor the log does not match.
	Problems []string
}

// VerifyAnchors verifies the chain and then checks every anchor against it: the
// log must hold an entry at anchor.Seq with exactly anchor.Hash. A chain error
// is returned as an error (with the count of valid entries); anchor mismatches
// are collected in the report so all of them are shown.
func VerifyAnchors(filename string, anchors []Anchor) (AnchorReport, error) {
	return verifyAnchors(func(visit func(int, Entry)) (int, error) { return walk(filename, visit) }, anchors)
}

// VerifyAnchorsBytes is VerifyAnchors over an in-memory copy of a log.
func VerifyAnchorsBytes(b []byte, anchors []Anchor) (AnchorReport, error) {
	return verifyAnchors(func(visit func(int, Entry)) (int, error) { return WalkBytes(b, visit) }, anchors)
}

func verifyAnchors(walkFn func(func(int, Entry)) (int, error), anchors []Anchor) (AnchorReport, error) {
	var rep AnchorReport
	want := make(map[int][]Anchor, len(anchors))
	for _, a := range anchors {
		want[a.Seq] = append(want[a.Seq], a)
	}
	got := make(map[int]string, len(want))
	n, err := walkFn(func(seq int, e Entry) {
		if _, ok := want[seq]; ok {
			got[seq] = e.Hash
		}
	})
	rep.Entries = n
	if err != nil {
		return rep, err
	}
	for _, a := range anchors {
		rep.Checked++
		if rep.Latest == nil || a.Seq > rep.Latest.Seq {
			a := a
			rep.Latest = &a
		}
		h, found := got[a.Seq]
		switch {
		case !found:
			rep.Problems = append(rep.Problems, fmt.Sprintf(
				"log truncated or rewritten: anchor at seq %d (time %s) hash %s not found (log has %d entries)",
				a.Seq, a.Time.Format(time.RFC3339), a.Hash, n))
		case h != a.Hash:
			rep.Problems = append(rep.Problems, fmt.Sprintf(
				"log truncated or rewritten: anchor at seq %d (time %s) hash %s mismatched (log has %s)",
				a.Seq, a.Time.Format(time.RFC3339), a.Hash, h))
		}
	}
	return rep, nil
}
