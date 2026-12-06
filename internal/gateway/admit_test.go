package gateway

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/hook"
	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
	"github.com/BibekTripathy/SecOpsPipeline/internal/quarantine"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner"
)

// countingScanner counts how often it is asked to scan.
type countingScanner struct{ calls atomic.Int32 }

func (*countingScanner) Name() string { return "counting" }
func (s *countingScanner) Scan(context.Context, *scanner.Target) ([]finding.Finding, error) {
	s.calls.Add(1)
	return nil, nil
}

func admitFixture(t *testing.T, admit func(context.Context, string, auth.Identity, []hook.RefUpdate) error) (g *Gateway, sc *countingScanner, auditPath, head string) {
	t.Helper()
	dir := t.TempDir()
	repo := filepath.Join(dir, "repo.git")
	gitRun(t, dir, "init", "--bare", repo)
	work := filepath.Join(dir, "work")
	gitRun(t, dir, "init", work)
	writeTestFile(t, filepath.Join(work, "a.txt"), "hi\n")
	gitRun(t, work, "add", ".")
	gitRun(t, work, "commit", "-m", "c")
	gitRun(t, work, "push", repo, "HEAD:refs/heads/main")
	head = gitRun(t, work, "rev-parse", "HEAD")

	auditPath = filepath.Join(dir, "audit.jsonl")
	log, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })

	sc = &countingScanner{}
	g = New(&Gateway{
		Config:   &config.Config{DataDir: dir},
		Policies: policy.NewSet(&policy.Policy{Version: 1, Default: policy.Release, FailClosed: true}),
		Scanners: scanner.NewRegistry(sc),
		Audit:    log,
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Admit:    admit,
	})
	g.register(&quarantine.Push{ID: "p1", Repo: "demo/play", Path: repo}, auth.Identity{User: auth.User{Username: "demo-visitor:0123456789abcdef"}})
	return g, sc, auditPath, head
}

func auditCount(t *testing.T, path string) int {
	t.Helper()
	n, err := audit.Walk(path, func(int, audit.Entry) {})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAdmitRefusalRejectsWithMessageAndDoesNoWork(t *testing.T) {
	const msg = "demo: only branches named try/<name> can be pushed here (got refs/heads/main)"
	var gotRepo string
	var gotID auth.Identity
	var gotUpdates []hook.RefUpdate
	g, sc, auditPath, head := admitFixture(t, func(_ context.Context, repo string, id auth.Identity, ups []hook.RefUpdate) error {
		gotRepo, gotID, gotUpdates = repo, id, ups
		return errors.New(msg)
	})
	updates := []hook.RefUpdate{{Ref: "refs/heads/main", OldRev: strings.Repeat("0", 40), NewRev: head}}

	resp := g.Decide(context.Background(), hook.Request{PushID: "p1", Updates: updates})

	if resp.Accept() {
		t.Fatal("a refused push was accepted")
	}
	if resp.Message != msg {
		t.Errorf("Message = %q, want the refusal text (the hook prints it as remote: lines)", resp.Message)
	}
	if resp.Err != "" {
		t.Errorf("Err = %q; the hook would prefix it and a refusal is not a gateway fault", resp.Err)
	}
	if got := sc.calls.Load(); got != 0 {
		t.Errorf("scanner ran %d times, want 0", got)
	}
	if n := auditCount(t, auditPath); n != 0 {
		t.Errorf("audit has %d entries, want none", n)
	}
	if gotRepo != "demo/play" || gotID.User.Username != "demo-visitor:0123456789abcdef" || len(gotUpdates) != 1 || gotUpdates[0].Ref != "refs/heads/main" {
		t.Errorf("Admit saw repo=%q id=%+v updates=%+v", gotRepo, gotID, gotUpdates)
	}
	// Recorded as decided and blocked, so Receive treats it as a normal
	// rejection and never forwards or parks it.
	st := g.lookup("p1")
	if st == nil || !st.decided || st.decision.Verdict != policy.Block {
		t.Errorf("state = %+v, want a decided block", st)
	}
}

func TestNilAdmitIsUnchanged(t *testing.T) {
	g, sc, auditPath, head := admitFixture(t, nil)
	updates := []hook.RefUpdate{{Ref: "refs/heads/main", OldRev: strings.Repeat("0", 40), NewRev: head}}

	resp := g.Decide(context.Background(), hook.Request{PushID: "p1", Updates: updates})

	if !resp.Accept() {
		t.Fatalf("resp = %+v, want release", resp)
	}
	if sc.calls.Load() != 1 {
		t.Errorf("scanner ran %d times, want 1", sc.calls.Load())
	}
	if n := auditCount(t, auditPath); n != 1 {
		t.Errorf("audit has %d entries, want 1", n)
	}
}

func TestAdmitNilErrorProceedsToScan(t *testing.T) {
	called := 0
	g, sc, auditPath, head := admitFixture(t, func(context.Context, string, auth.Identity, []hook.RefUpdate) error {
		called++
		return nil
	})
	updates := []hook.RefUpdate{{Ref: "refs/heads/try/x", OldRev: strings.Repeat("0", 40), NewRev: head}}
	resp := g.Decide(context.Background(), hook.Request{PushID: "p1", Updates: updates})
	if !resp.Accept() || called != 1 || sc.calls.Load() != 1 || auditCount(t, auditPath) != 1 {
		t.Errorf("resp=%+v admit calls=%d scans=%d audit=%d", resp, called, sc.calls.Load(), auditCount(t, auditPath))
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
