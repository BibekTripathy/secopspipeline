package gateway

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

func TestExpireHoldRefusesBadNotesAndMissingReviewer(t *testing.T) {
	ctx := context.Background()
	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	cases := []struct {
		name string
		note string
		want error
	}{
		{"blank", "   ", ErrNoteRequired},
		{"empty", "", ErrNoteRequired},
		{"too long", strings.Repeat("a", MaxNoteLength+1), ErrNoteTooLong},
		{"credential", "stale, key " + secret, ErrNoteContainsSecret},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newReviewEnv(t)
			err := e.r.ExpireHold(ctx, "p1", e.who, "cli", tc.note)
			if !errors.Is(err, tc.want) {
				t.Fatalf("ExpireHold = %v, want %v", err, tc.want)
			}
			if err != nil && strings.Contains(err.Error(), secret) {
				t.Error("the raw secret appears in the error")
			}
			e.assertUntouched(t)
		})
	}

	t.Run("missing reviewer", func(t *testing.T) {
		e := newReviewEnv(t)
		if err := e.r.ExpireHold(ctx, "p1", ReviewerIdentity{}, "cli", "gone"); err == nil {
			t.Fatal("ExpireHold without a reviewer succeeded")
		}
		e.assertUntouched(t)
	})
}

func TestExpireHoldResolvesAndAudits(t *testing.T) {
	e := newReviewEnv(t)
	ctx := context.Background()
	if err := e.r.ExpireHold(ctx, "p1", e.who, "cli", "  abandoned branch  "); err != nil {
		t.Fatal(err)
	}
	h, err := e.db.HeldPushByID(ctx, "p1")
	if err != nil {
		t.Fatal(err)
	}
	if h.State != store.HeldExpired || h.ResolvedBy != e.who.ID {
		t.Errorf("hold = state %q, resolved_by %q", h.State, h.ResolvedBy)
	}
	if _, err := os.Stat(e.hold.QuarantinePath); !os.IsNotExist(err) {
		t.Errorf("quarantine should be reclaimed, stat err = %v", err)
	}
	if e.pushedUpstream() {
		t.Error("an expired push reached upstream")
	}
	got := e.entries(t)
	if len(got) != 1 {
		t.Fatalf("%d audit entries, want 1: %+v", len(got), got)
	}
	want := []string{"review: expired", "note: abandoned branch", "via: cli"}
	if got[0].Actor != "alice" || got[0].Verdict != "expired" || strings.Join(got[0].Reasons, "|") != strings.Join(want, "|") {
		t.Errorf("entry = %+v", got[0])
	}
}

func TestExpireHoldFailsClosedWhenAuditWriteFails(t *testing.T) {
	e := newReviewEnv(t)
	e.closeAudit(t)
	err := e.r.ExpireHold(context.Background(), "p1", e.who, "cli", "stale")
	if !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("ExpireHold with a dead audit log = %v, want ErrAuditUnavailable", err)
	}
	e.assertUntouched(t)
}

func TestExpireHoldIsIdempotent(t *testing.T) {
	e := newReviewEnv(t)
	ctx := context.Background()
	if err := e.r.ExpireHold(ctx, "p1", e.who, "cli", "stale"); err != nil {
		t.Fatal(err)
	}
	before := len(e.entries(t))
	err := e.r.ExpireHold(ctx, "p1", e.who, "cli", "again")
	if !errors.Is(err, ErrAlreadyExpired) {
		t.Fatalf("second ExpireHold = %v, want ErrAlreadyExpired", err)
	}
	var ae *AlreadyExpiredError
	if !errors.As(err, &ae) || ae.ID != "p1" {
		t.Errorf("error = %#v, want *AlreadyExpiredError for p1", err)
	}
	if err.Error() != "push p1 was already expired; nothing was forwarded" {
		t.Errorf("message = %q", err)
	}
	if after := len(e.entries(t)); after != before {
		t.Errorf("audit entries %d -> %d, want unchanged", before, after)
	}
	if errors.Is(err, ErrHoldConflict) {
		t.Error("already-expired must not be reported as a conflict")
	}
}

func TestExpireHoldConflictsWithApprovedAndRejected(t *testing.T) {
	ctx := context.Background()
	t.Run("rejected", func(t *testing.T) {
		e := newReviewEnv(t)
		if err := e.r.Reject(ctx, "p1", e.who, "cli", "no"); err != nil {
			t.Fatal(err)
		}
		before := len(e.entries(t))
		if err := e.r.ExpireHold(ctx, "p1", e.who, "cli", "late"); !errors.Is(err, ErrHoldConflict) {
			t.Fatalf("ExpireHold on a rejected hold = %v, want ErrHoldConflict", err)
		}
		if after := len(e.entries(t)); after != before {
			t.Errorf("audit entries %d -> %d, want unchanged", before, after)
		}
		if h, _ := e.db.HeldPushByID(ctx, "p1"); h.State != store.HeldRejected {
			t.Errorf("state = %q, want rejected", h.State)
		}
	})
	t.Run("approved", func(t *testing.T) {
		e := newReviewEnv(t)
		if _, err := e.r.Approve(ctx, "p1", e.who, "cli", "ok"); err != nil {
			t.Fatal(err)
		}
		before := len(e.entries(t))
		if err := e.r.ExpireHold(ctx, "p1", e.who, "cli", "late"); !errors.Is(err, ErrHoldConflict) {
			t.Fatalf("ExpireHold on an approved hold = %v, want ErrHoldConflict", err)
		}
		if after := len(e.entries(t)); after != before {
			t.Errorf("audit entries %d -> %d, want unchanged", before, after)
		}
		if h, _ := e.db.HeldPushByID(ctx, "p1"); h.State != store.HeldApproved {
			t.Errorf("state = %q, want approved", h.State)
		}
	})
}

// The age-based path and the manual path share expireHold: the automatic one
// is attributed to "system" with its fixed note, and does not touch a hold the
// manual one already resolved.
func TestAgeExpiryAndManualExpiryShareOneHelper(t *testing.T) {
	ctx := context.Background()

	e := newReviewEnv(t)
	stale, err := e.r.Expire(ctx, time.Hour)
	if err != nil || len(stale) != 1 {
		t.Fatalf("Expire = (%d, %v), want one", len(stale), err)
	}
	en := e.entries(t)[0]
	want := []string{"review: expired", "note: expired without review"}
	if en.Actor != "system" || en.Verdict != "expired" || strings.Join(en.Reasons, "|") != strings.Join(want, "|") {
		t.Errorf("entry = %+v", en)
	}
	if h, _ := e.db.HeldPushByID(ctx, "p1"); h.State != store.HeldExpired || h.ResolvedBy != "" {
		t.Errorf("hold = %q resolved by %q, want expired by nobody", h.State, h.ResolvedBy)
	}
	if _, err := os.Stat(e.hold.QuarantinePath); !os.IsNotExist(err) {
		t.Error("quarantine should be reclaimed")
	}

	e2 := newReviewEnv(t)
	if err := e2.r.ExpireHold(ctx, "p1", e2.who, "cli", "stale"); err != nil {
		t.Fatal(err)
	}
	stale, err = e2.r.Expire(ctx, time.Hour)
	if err != nil || len(stale) != 0 {
		t.Fatalf("Expire after ExpireHold = (%d, %v), want none", len(stale), err)
	}
	if n := len(e2.entries(t)); n != 1 {
		t.Errorf("%d audit entries, want 1", n)
	}
}
