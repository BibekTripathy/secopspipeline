package demo

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

func gitOut(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com",
		"GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com", "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestResetEndToEnd(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	upstream := filepath.Join(dir, "data", "demo", "d.git")
	cfg, _ := cfgFor(t, upstream)
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.Demo.ResetInterval = 6 * time.Hour
	if err := os.MkdirAll(filepath.Dir(upstream), 0o700); err != nil {
		t.Fatal(err)
	}
	bare(t, upstream)

	// An upstream with a commit.
	tree := gitOut(t, "-C", upstream, "hash-object", "-t", "tree", "-w", "--stdin")
	rev := gitOut(t, "-C", upstream, "commit-tree", tree, "-m", "visitor")
	gitOut(t, "-C", upstream, "update-ref", "refs/heads/try/x", rev)

	db, err := store.Open(ctx, cfg.DatabasePath())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	u, err := db.CreateUser(ctx, auth.User{Username: "demo-visitor"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateHeldPush(ctx, store.HeldPush{ID: "h1", Repo: "d", Ref: "refs/heads/try/x",
		NewRev: rev, ActorUserID: u.ID, QuarantinePath: "/x"}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateForward(ctx, store.PendingForward{PushID: "f1", Repo: "d", QuarantinePath: "/y",
		Refs: []store.ForwardRef{{Ref: "refs/heads/try/x", NewRev: rev}}}); err != nil {
		t.Fatal(err)
	}

	// Quarantine and report files, including a symlink out that must not be followed.
	outside := filepath.Join(dir, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(outside, "keep.txt")
	os.WriteFile(keep, []byte("x"), 0o600)
	for _, d := range []string{cfg.QuarantineDir(), cfg.ReportsDir()} {
		if err := os.MkdirAll(filepath.Join(d, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(d, "sub", "f"), []byte("x"), 0o600)
		os.WriteFile(filepath.Join(d, "top"), []byte("x"), 0o600)
	}
	os.Symlink(outside, filepath.Join(cfg.ReportsDir(), "link"))

	// Audit log with entries; epoch before.
	l, err := audit.Open(cfg.AuditLogPath())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var oldHead string
	for _, id := range []string{"a", "b"} {
		e, err := l.Append(audit.Entry{PushID: id, Verdict: "released", Actor: "x"})
		if err != nil {
			t.Fatal(err)
		}
		oldHead = e.Hash
	}
	if err := storeEpoch(cfg.DemoDir(), "oldepoch"); err != nil {
		t.Fatal(err)
	}

	gate := NewGate(cfg.DemoDir(), cfg.Demo.ResetWait)
	now := time.Date(2026, 5, 1, 7, 0, 0, 0, time.UTC)
	res, err := Reset(ctx, cfg, db, gate, now)
	if err != nil {
		t.Fatal(err)
	}

	if res.Holds != 1 || res.Forwards != 1 || res.PrevAuditEntries != 2 || res.PrevAuditHead != oldHead {
		t.Errorf("result = %+v (old head %s)", res, oldHead)
	}
	if len(res.Upstreams) != 1 || res.Upstreams[0] != upstream {
		t.Errorf("upstreams = %v", res.Upstreams)
	}
	if hs, _ := db.ListHeldPushes(ctx, ""); len(hs) != 0 {
		t.Errorf("holds left: %d", len(hs))
	}
	if fs, _ := db.ListForwards(ctx, ""); len(fs) != 0 {
		t.Errorf("forwards left: %d", len(fs))
	}
	if _, err := db.UserByUsername(ctx, "demo-visitor"); err != nil {
		t.Errorf("user removed: %v", err)
	}
	for _, d := range []string{cfg.QuarantineDir(), cfg.ReportsDir()} {
		ents, err := os.ReadDir(d)
		if err != nil || len(ents) != 0 {
			t.Errorf("%s: %d entries, %v; want an empty dir", d, len(ents), err)
		}
	}
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("a symlink target outside the data dir was followed: %v", err)
	}
	if refs := gitOut(t, "-C", upstream, "for-each-ref"); refs != "" {
		t.Errorf("upstream refs left: %q", refs)
	}
	if got := gitOut(t, "-C", upstream, "rev-parse", "--is-bare-repository"); got != "true" {
		t.Errorf("upstream is not bare: %q", got)
	}

	var entries []audit.Entry
	n, err := audit.Walk(cfg.AuditLogPath(), func(_ int, e audit.Entry) { entries = append(entries, e) })
	if err != nil || n != 1 {
		t.Fatalf("audit: %d entries, %v; want 1 verifying", n, err)
	}
	e := entries[0]
	if e.Verdict != "demo-reset" || e.Actor != "system" || !e.Time.Equal(now) ||
		e.PushID != "demo-reset-"+res.Epoch[:8] || e.PrevHash != audit.GenesisHash {
		t.Errorf("entry = %+v", e)
	}
	wantReasons := []string{
		"previous chain: 2 entries, head " + oldHead,
		"next reset: 2026-05-01T12:00:00Z",
	}
	if len(e.Reasons) != 2 || e.Reasons[0] != wantReasons[0] || e.Reasons[1] != wantReasons[1] {
		t.Errorf("reasons = %q, want %q", e.Reasons, wantReasons)
	}
	// The open handle keeps working.
	if _, err := l.Append(audit.Entry{PushID: "c", Verdict: "released"}); err != nil {
		t.Errorf("append after reset: %v", err)
	}

	if got, _ := ReadEpoch(cfg.DemoDir()); got != res.Epoch || got == "oldepoch" || len(got) != 32 {
		t.Errorf("epoch = %q, result %q", got, res.Epoch)
	}
	if _, err := os.Stat(filepath.Join(cfg.DemoDir(), markerFile)); !os.IsNotExist(err) {
		t.Errorf("gate marker left behind: %v", err)
	}
	// And a second reset works (safe to re-run) and changes the epoch again.
	res2, err := Reset(ctx, cfg, db, gate, now)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Epoch == res.Epoch || res2.PrevAuditEntries != 2 {
		t.Errorf("second reset: %+v", res2)
	}
}

func TestResetRefusesWhenDisabled(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	upstream := filepath.Join(dir, "data", "demo", "d.git")
	cfg, _ := cfgFor(t, upstream)
	cfg.Demo.Enabled = false
	cfg.DataDir = filepath.Join(dir, "data")
	os.MkdirAll(cfg.DemoDir(), 0o700)
	bare(t, upstream)
	db, err := store.Open(ctx, cfg.DatabasePath())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	u, _ := db.CreateUser(ctx, auth.User{Username: "v"})
	db.CreateHeldPush(ctx, store.HeldPush{ID: "h1", Repo: "d", Ref: "r", NewRev: "n", ActorUserID: u.ID, QuarantinePath: "/x"})

	_, err = Reset(ctx, cfg, db, NewGate(cfg.DemoDir(), time.Minute), time.Now())
	if err == nil || !strings.Contains(err.Error(), "not enabled") {
		t.Fatalf("Reset = %v, want a not-enabled refusal", err)
	}
	if hs, _ := db.ListHeldPushes(ctx, ""); len(hs) != 1 {
		t.Errorf("hold was wiped despite the refusal")
	}
	if _, err := os.Stat(filepath.Join(cfg.DemoDir(), lockFile)); !os.IsNotExist(err) {
		t.Errorf("gate files created by a refused reset")
	}
}

func TestReadEpochMissing(t *testing.T) {
	if got, err := ReadEpoch(t.TempDir()); got != "" || err != nil {
		t.Errorf("ReadEpoch(empty) = %q, %v", got, err)
	}
	dir := t.TempDir()
	a, err := writeEpoch(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := writeEpoch(dir)
	if got, _ := ReadEpoch(dir); got != b || a == b || len(a) != 32 {
		t.Errorf("epochs: %q %q read %q", a, b, got)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Errorf("temp files left behind: %v", ents)
	}
}
