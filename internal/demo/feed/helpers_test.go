package feed

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/sarif"
)

const (
	epochA = "abcdef0123456789abcdef0123456789"
	epochB = "1234567890abcdef1234567890abcdef"

	// Distinctive values planted in audit entries; none may reach the feed.
	plantNote  = "note: zebra-unique-note"
	plantRef   = "refs/heads/try/unicorn"
	plantActor = "demo-visitor:0123456789abcdef"
	plantRepo  = "secret-repo-name"
)

type env struct {
	t       *testing.T
	dir     string
	audit   string
	reports string
	epoch   string
	log     *audit.Log
	logs    *captureHandler
}

func newEnv(t *testing.T) *env {
	t.Helper()
	d := t.TempDir()
	e := &env{
		t: t, dir: d,
		audit:   filepath.Join(d, "data", "audit.jsonl"),
		reports: filepath.Join(d, "data", "reports"),
		epoch:   filepath.Join(d, "data", "demo"),
		logs:    &captureHandler{},
	}
	for _, p := range []string{e.reports, e.epoch} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	e.setEpoch(epochA)
	l, err := audit.Open(e.audit, audit.WithLogger(slog.New(slog.DiscardHandler)))
	if err != nil {
		t.Fatal(err)
	}
	e.log = l
	t.Cleanup(func() { l.Close() })
	return e
}

func (e *env) setEpoch(v string) {
	e.t.Helper()
	if err := os.WriteFile(filepath.Join(e.epoch, "epoch"), []byte(v+"\n"), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func pid(n int) string { return fmt.Sprintf("%016x", n) }

// add appends an audit entry carrying planted private values.
func (e *env) add(verdict, push string) audit.Entry {
	e.t.Helper()
	got, err := e.log.Append(audit.Entry{
		Time: time.Date(2026, 12, 7, 10, 0, 0, 123456789, time.UTC), PushID: push,
		Repo: plantRepo, Ref: plantRef, Actor: plantActor, Verdict: verdict,
		FindingCount: 1, Reasons: []string{plantNote, "via: zebra-via"},
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return got
}

type fnd struct {
	rule string
	sev  finding.Severity
}

// report writes a real SARIF report, with optional suppressed findings.
func (e *env) report(push string, fs []fnd, suppressed ...fnd) {
	e.t.Helper()
	mk := func(x fnd) finding.Finding {
		return finding.Finding{RuleID: x.rule, Scanner: "secrets", Severity: x.sev, Message: "m", File: "a.txt", Line: 1}
	}
	var all []finding.Finding
	for _, x := range fs {
		all = append(all, mk(x))
	}
	rep := sarif.Build(all, "test", map[string]string{"push_id": push})
	var sup []sarif.SuppressedFinding
	for _, x := range suppressed {
		sup = append(sup, sarif.SuppressedFinding{Finding: mk(x), Justification: "waived"})
	}
	sarif.AppendSuppressed(&rep, sup)
	f, err := os.Create(filepath.Join(e.reports, push+".sarif.json"))
	if err != nil {
		e.t.Fatal(err)
	}
	defer f.Close()
	if err := sarif.Write(f, rep); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) opts() Options {
	return Options{
		AuditLog: e.audit, ReportsDir: e.reports, EpochDir: e.epoch,
		Poll: 5 * time.Millisecond, ReportWait: 300 * time.Millisecond,
		Log: slog.New(e.logs),
	}
}

// start builds a Feed and runs it until the test ends.
func (e *env) start(mod ...func(*Options)) *Feed {
	e.t.Helper()
	o := e.opts()
	for _, m := range mod {
		m(&o)
	}
	f, err := New(o)
	if err != nil {
		e.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()
	e.t.Cleanup(func() {
		cancel()
		f.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			e.t.Error("Run did not return")
		}
	})
	return f
}

// captureHandler records slog records.
type captureHandler struct {
	mu   sync.Mutex
	recs []slog.Record
	attr []string
}

func (h *captureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.recs = append(h.recs, r)
	s := r.Message
	r.Attrs(func(a slog.Attr) bool { s += " " + a.Key + "=" + a.Value.String(); return true })
	h.attr = append(h.attr, s)
	return nil
}
func (h *captureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(string) slog.Handler      { return h }

// count returns how many records are at or above lvl.
func (h *captureHandler) count(lvl slog.Level) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, r := range h.recs {
		if r.Level >= lvl {
			n++
		}
	}
	return n
}

func (h *captureHandler) all() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.attr...)
}

// recv reads one message or fails after d.
func recv(t *testing.T, s *Sub, d time.Duration) Message {
	t.Helper()
	select {
	case m, ok := <-s.C():
		if !ok {
			t.Fatalf("subscription closed (dropped=%v)", s.Dropped())
		}
		return m
	case <-time.After(d):
		t.Fatalf("no message within %v", d)
	}
	return Message{}
}

// quiet fails if a message arrives within d.
func quiet(t *testing.T, s *Sub, d time.Duration) {
	t.Helper()
	select {
	case m, ok := <-s.C():
		if ok {
			t.Fatalf("unexpected message %s %q", m.ID, m.Data)
		}
		t.Fatalf("subscription closed unexpectedly")
	case <-time.After(d):
	}
}

func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func decode(t *testing.T, m Message) map[string]any {
	t.Helper()
	var v map[string]any
	if err := jsonUnmarshal(m.Data, &v); err != nil {
		t.Fatalf("payload %q: %v", m.Data, err)
	}
	return v
}
