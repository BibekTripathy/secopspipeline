package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// demoCLIEnv writes a config (demo on or off) with one hold, one audit entry
// and an upstream with a ref.
func demoCLIEnv(t *testing.T, demoOn bool) (cfgPath string, db *store.DB, upstream, auditPath string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	ctx := context.Background()
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	upstream = filepath.Join(data, "demo", "d.git")
	if err := os.MkdirAll(filepath.Dir(upstream), 0o700); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, dir, "init", "--bare", "--quiet", upstream)
	tree := gitCmd(t, upstream, "hash-object", "-t", "tree", "-w", "--stdin")
	rev := gitCmd(t, upstream, "commit-tree", tree, "-m", "v")
	gitCmd(t, upstream, "update-ref", "refs/heads/try/x", rev)

	cfg := "listen: 127.0.0.1:0\nadmin_listen: \"\"\ndata_dir: " + data + "\n"
	repo := "repos:\n  d:\n    url: " + upstream + "\n"
	if demoOn {
		cfg += "demo:\n  enabled: true\n  public_url: https://demo.example.com\n"
		repo += "    demo: true\n"
	}
	cfgPath = filepath.Join(dir, "gateway.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg+repo), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, filepath.Join(data, "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	u, err := db.CreateUser(ctx, auth.User{Username: "v"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateHeldPush(ctx, store.HeldPush{ID: "h1", Repo: "d", Ref: "refs/heads/try/x",
		NewRev: rev, ActorUserID: u.ID, QuarantinePath: "/x"}); err != nil {
		t.Fatal(err)
	}
	auditPath = filepath.Join(data, "audit.jsonl")
	l, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(audit.Entry{PushID: "p", Verdict: "released", Actor: "v"}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	return cfgPath, db, upstream, auditPath
}

func TestDemoResetRefusesInNormalMode(t *testing.T) {
	cfgPath, db, upstream, auditPath := demoCLIEnv(t, false)
	before, _ := os.ReadFile(auditPath)

	var out bytes.Buffer
	err := runDemoTo(&out, []string{"reset", "-config", cfgPath})
	if err == nil || !strings.Contains(err.Error(), "demo mode is not enabled in "+cfgPath+"; refusing to wipe anything") {
		t.Fatalf("err = %v, want the not-enabled refusal", err)
	}
	if out.Len() != 0 {
		t.Errorf("printed %q", out.String())
	}
	if hs, _ := db.ListHeldPushes(context.Background(), ""); len(hs) != 1 {
		t.Error("hold was wiped")
	}
	if got := gitCmd(t, upstream, "for-each-ref"); got == "" {
		t.Error("upstream was wiped")
	}
	if after, _ := os.ReadFile(auditPath); !bytes.Equal(before, after) {
		t.Error("audit log changed")
	}
}

func TestDemoResetInDemoMode(t *testing.T) {
	cfgPath, db, upstream, auditPath := demoCLIEnv(t, true)

	var out bytes.Buffer
	if err := runDemoTo(&out, []string{"reset", "-config", cfgPath}); err != nil {
		t.Fatalf("reset: %v", err)
	}
	for _, want := range []string{"1 held pushes", "0 queued forwards", "replaced 1 entries", upstream, "epoch:", "next reset:"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if hs, _ := db.ListHeldPushes(context.Background(), ""); len(hs) != 0 {
		t.Error("hold not wiped")
	}
	if got := gitCmd(t, upstream, "for-each-ref"); got != "" {
		t.Errorf("upstream refs left: %q", got)
	}
	if n, err := audit.Verify(auditPath); err != nil || n != 1 {
		t.Errorf("audit = %d, %v; want 1 entry", n, err)
	}
}

func TestDemoUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"bogus"}, {"-h"}} {
		var out bytes.Buffer
		if err := runDemoTo(&out, args); err == nil {
			t.Errorf("runDemoTo(%v) = nil, want an error", args)
		}
	}
}
