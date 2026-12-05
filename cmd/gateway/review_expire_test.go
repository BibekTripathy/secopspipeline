package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

func TestReviewCLIExpireIDNeedsANoteBeforeOpeningAnything(t *testing.T) {
	// No config at all: the check must fire before anything is opened.
	cmd := exec.Command(os.Args[0], "-test.run=^TestReviewCLIHelper$")
	raw, _ := json.Marshal([]string{"-config", "/nonexistent/gateway.yaml", "-expire-id", "p1", "-as", "alice", "-note", "  "})
	cmd.Env = append(os.Environ(), helperEnv+"="+string(raw))
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err == nil {
		t.Fatal("exit = 0, want non-zero")
	}
	if !strings.Contains(errb.String(), "-note is required") {
		t.Errorf("stderr = %q, want the note-required message", errb.String())
	}

	e := newCLIEnv(t)
	before, _ := os.ReadFile(e.auditPath)
	_, stderr, exit := e.run(t, "-expire-id", "p1", "-as", "alice")
	if exit == 0 || !strings.Contains(stderr, "-note is required") {
		t.Errorf("exit = %d, stderr = %q", exit, stderr)
	}
	e.nothingRecorded(t, before)
}

func TestReviewCLIExpireIDExpiresOnceAndIsIdempotent(t *testing.T) {
	e := newCLIEnv(t)

	stdout, stderr, exit := e.run(t, "-expire-id", "p1", "-as", "alice", "-note", "abandoned")
	if exit != 0 || strings.TrimSpace(stdout) != "expired p1; nothing was forwarded" {
		t.Fatalf("exit = %d\nstdout: %q\nstderr: %q", exit, stdout, stderr)
	}
	h, err := e.db.HeldPushByID(context.Background(), "p1")
	if err != nil || h.State != store.HeldExpired {
		t.Fatalf("hold = %q, %v; want expired", h.State, err)
	}
	if _, err := os.Stat(e.quar); !os.IsNotExist(err) {
		t.Error("quarantine should be reclaimed")
	}
	after1, _ := os.ReadFile(e.auditPath)
	if !strings.Contains(string(after1), `"verdict":"expired"`) || !strings.Contains(string(after1), "via: cli") {
		t.Errorf("audit log lacks the expired entry: %s", after1)
	}

	stdout, stderr, exit = e.run(t, "-expire-id", "p1", "-as", "alice", "-note", "again")
	if exit != 0 || !strings.Contains(stdout, "push p1 was already expired; nothing was forwarded") {
		t.Errorf("second run: exit = %d\nstdout: %q\nstderr: %q", exit, stdout, stderr)
	}
	after2, _ := os.ReadFile(e.auditPath)
	if !bytes.Equal(after1, after2) {
		t.Error("the second run changed the audit log")
	}
}

func TestShowHeldPrintsTheExpireHint(t *testing.T) {
	r, ctx := reviewFixture(t)
	got, err := captureStdout(t, func() error { return showHeld(ctx, r, "p2") })
	if err != nil {
		t.Fatal(err)
	}
	want := "expire with:   gateway review -expire-id p2 -as <you> -note \"<why>\"\n"
	if !strings.HasSuffix(got, want) {
		t.Errorf("showHeld output does not end with the expire hint:\n%q", got)
	}
}
