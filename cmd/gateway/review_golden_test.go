package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// captureStdout runs fn and returns what it wrote to os.Stdout.
func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	rd, wr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = wr
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(rd)
		done <- string(b)
	}()
	runErr := fn()
	wr.Close()
	os.Stdout = old
	return <-done, runErr
}

func reviewFixture(t *testing.T) (*gateway.Reviewer, context.Context) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	u, err := db.CreateUser(ctx, auth.User{Username: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	fs := []finding.Finding{
		{RuleID: "aws-access-key-id", Severity: finding.SeverityCritical, Message: "AWS access key id committed", File: "app.go", Line: 12, Redacted: "AKIA****MPLE"},
		{RuleID: "high-file", Severity: finding.SeverityHigh, Message: "file only", File: "cfg/app.yaml"},
		{RuleID: "medium-commit", Severity: finding.SeverityMedium, Message: "commit only", Commit: "0123456789abcdef"},
		{RuleID: "low-none", Severity: finding.SeverityLow, Message: "no location", Redacted: "x****y"},
	}
	h := store.HeldPush{
		ID: "p1", Repo: "acme/api", Ref: "refs/heads/main",
		OldRev: "aaaaaaaaaaaaaaaa", NewRev: "bbb", ActorUserID: u.ID, QuarantinePath: "/tmp/q/p1",
		Findings: fs, Reasons: []string{`rule "any-secret" -> hold`},
		CreatedAt: time.Now().Add(-3*time.Hour - 5*time.Minute),
	}
	if err := db.CreateHeldPush(ctx, h); err != nil {
		t.Fatal(err)
	}
	h2 := store.HeldPush{
		ID: "p2", Repo: "acme/web", Ref: "refs/heads/dev", NewRev: "ccc", ActorUserID: u.ID,
		QuarantinePath: "/tmp/q/p2", CreatedAt: time.Now().Add(-30 * time.Second),
	}
	if err := db.CreateHeldPush(ctx, h2); err != nil {
		t.Fatal(err)
	}
	return &gateway.Reviewer{DB: db}, ctx
}

func TestShowHeldGolden(t *testing.T) {
	r, ctx := reviewFixture(t)

	got, err := captureStdout(t, func() error { return showHeld(ctx, r, "p1") })
	if err != nil {
		t.Fatal(err)
	}
	want := "push     p1\nrepo     acme/api\nref      refs/heads/main\n" +
		"commits  aaaaaaaa..bbb\nactor    dev\nstate    pending\nwaiting  3h\n\n" +
		"4 finding(s):\n\n" +
		"  critical  aws-access-key-id            app.go:12\n" +
		"            AWS access key id committed [AKIA****MPLE]\n" +
		"  high      high-file                    cfg/app.yaml\n" +
		"            file only\n" +
		"  medium    medium-commit                01234567\n" +
		"            commit only\n" +
		"  low       low-none                     -\n" +
		"            no location [x****y]\n" +
		"\nwhy it was held:\n  - rule \"any-secret\" -> hold\n" +
		"\napprove with:  gateway review -approve p1 -as <you> -note \"<why>\"\n" +
		"reject with:   gateway review -reject  p1 -as <you> -note \"<why>\"\n" +
		"expire with:   gateway review -expire-id p1 -as <you> -note \"<why>\"\n"
	if got != want {
		t.Errorf("showHeld output changed.\n got: %q\nwant: %q", got, want)
	}

	got, err = captureStdout(t, func() error { return showHeld(ctx, r, "p2") })
	if err != nil {
		t.Fatal(err)
	}
	want = "push     p2\nrepo     acme/web\nref      refs/heads/dev\n" +
		"commits  ..ccc\nactor    dev\nstate    pending\nwaiting  just now\n\n" +
		"no findings recorded\n" +
		"\napprove with:  gateway review -approve p2 -as <you> -note \"<why>\"\n" +
		"reject with:   gateway review -reject  p2 -as <you> -note \"<why>\"\n" +
		"expire with:   gateway review -expire-id p2 -as <you> -note \"<why>\"\n"
	if got != want {
		t.Errorf("showHeld (no findings) output changed.\n got: %q\nwant: %q", got, want)
	}
}

func TestListHeldGolden(t *testing.T) {
	r, ctx := reviewFixture(t)
	got, err := captureStdout(t, func() error { return listHeld(ctx, r) })
	if err != nil {
		t.Fatal(err)
	}
	want := "ID  REPO      REF              ACTOR  FINDINGS  WAITING\n" +
		"p2  acme/web  refs/heads/dev   dev    0         just now\n" +
		"p1  acme/api  refs/heads/main  dev    4         3h\n"
	if got != want {
		t.Errorf("listHeld output changed.\n got: %q\nwant: %q", got, want)
	}
}

// -note is required with -approve and -reject, and the mistake is reported
// before the config is read or anything is opened (the config path here does
// not exist, so reaching it would give a different error).
func TestReviewRequiresNote(t *testing.T) {
	for _, flag := range []string{"-approve", "-reject"} {
		for _, args := range [][]string{
			{"-config", "/nonexistent.yaml", flag, "p1", "-as", "alice"},
			{"-config", "/nonexistent.yaml", flag, "p1", "-as", "alice", "-note", "   "},
		} {
			err := runReview(args)
			if err == nil || !strings.Contains(err.Error(), "-note is required") {
				t.Errorf("runReview(%v) error = %v, want a -note is required error", args, err)
			}
		}
	}
}
