package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// Reviewer resolves pushes parked by a hold verdict.
//
// It works directly against the database, the quarantine repositories on
// disk and the upstream remote, so a review can be carried out by the
// CLI without the gateway process being involved. That matters: a held
// push must still be approvable after the gateway has been restarted.
type Reviewer struct {
	Config *config.Config
	DB     *store.DB
	Audit  *audit.Log
	// Outbox delivers approved pushes. It must share the Reviewer's database
	// (Outbox.Store) so the approval and its queue row commit together.
	Outbox *Outbox
	// Gate, when set, is entered once at the top of Approve, Reject,
	// ExpireHold and Expire, for the whole method. Nil in normal mode.
	Gate Gate
}

// Pending lists pushes awaiting a decision.
func (r *Reviewer) Pending(ctx context.Context) ([]store.HeldPush, error) {
	return r.DB.ListHeldPushes(ctx, store.HeldPending)
}

// Get returns one held push.
func (r *Reviewer) Get(ctx context.Context, id string) (store.HeldPush, error) {
	return r.DB.HeldPushByID(ctx, id)
}

// ErrAlreadyApproved is returned (wrapped in an AlreadyApprovedError) by
// Approve for a hold that was already approved. Approving again is a no-op:
// nothing is audited and nothing is queued twice. Callers that want
// idempotent behaviour treat it as success.
var ErrAlreadyApproved = errors.New("already approved")

// ErrAlreadyExpired is returned (wrapped in an AlreadyExpiredError) by
// ExpireHold for a hold that was already expired. Expiring again is a no-op:
// nothing is audited or changed. Callers that want idempotent behaviour treat
// it as success.
var ErrAlreadyExpired = errors.New("already expired")

// ErrHoldConflict is returned by Approve for a hold that was rejected or
// expired, so it can no longer be approved, and by ExpireHold for a hold that
// was approved or rejected.
var ErrHoldConflict = errors.New("hold already resolved")

// ErrNoteRequired is returned by Approve and Reject when the note is empty
// (or only whitespace). Front ends map it to a "fix your input" answer
// without matching on the message.
var ErrNoteRequired = errors.New("a note is required")

// ErrAuditUnavailable is returned (wrapped) when a decision could not be
// recorded in the audit log. The decision is then rolled back, so the push is
// still pending and nothing was forwarded; front ends report it as "service
// unavailable" rather than as a server bug.
var ErrAuditUnavailable = errors.New("audit log unavailable; the decision was not recorded and nothing changed")

// AlreadyApprovedError says which push was approved before.
type AlreadyApprovedError struct{ ID string }

func (e *AlreadyApprovedError) Error() string {
	return fmt.Sprintf("push %s was already approved; it is queued/forwarded", e.ID)
}

// Is makes errors.Is(err, ErrAlreadyApproved) match.
func (e *AlreadyApprovedError) Is(target error) bool { return target == ErrAlreadyApproved }

// AlreadyExpiredError says which push was expired before.
type AlreadyExpiredError struct{ ID string }

func (e *AlreadyExpiredError) Error() string {
	return fmt.Sprintf("push %s was already expired; nothing was forwarded", e.ID)
}

// Is makes errors.Is(err, ErrAlreadyExpired) match.
func (e *AlreadyExpiredError) Is(target error) bool { return target == ErrAlreadyExpired }

// ApproveResult says where an approved push stands. The push is always
// queued by the time Approve returns; it is not necessarily forwarded.
type ApproveResult struct {
	PushID string
	// Attempted is false when the first delivery attempt could not be made
	// (for example the queue row could not be read back); the retrier will
	// pick the push up.
	Attempted bool
	// Forward is the outcome of that first attempt.
	Forward ForwardOutcome
}

// Forwarded reports whether the first attempt already delivered the push.
func (a ApproveResult) Forwarded() bool { return a.Attempted && a.Forward.Result == ResultForwarded }

// Approve releases a held push: it records the decision, queues the push in
// the forward outbox and makes the first delivery attempt.
//
// The claim, the outbox row and the audit entry are one transaction (see
// decide): if the audit entry cannot be written the push stays pending, no
// row exists and nothing is forwarded; and an approved hold always has its
// outbox row, so a crash right after the commit cannot strand it.
//
// Delivery then goes through the same Outbox.Attempt as a released push, on
// a context detached from the caller's (plus the forward timeout): an HTTP
// client that disconnects must not cancel the push of a decision that is
// already committed. Outcomes are audited by the outbox as separate
// forwarded / forward_failed entries, and a failure is retried by the
// background retrier and `gateway retry`, which also reclaim the quarantine
// repo once the push lands. So a nil error means "approved and queued", not
// "forwarded": see ApproveResult.
//
// Approving an approved hold returns ErrAlreadyApproved without writing
// anything; a rejected or expired one returns ErrHoldConflict.
//
// A note is required: both the CLI and the dashboard come through here, so
// the rule cannot be bypassed by one front end.
func (r *Reviewer) Approve(ctx context.Context, id string, who ReviewerIdentity, via, note string) (ApproveResult, error) {
	release, gerr := enter(r.Gate)
	if gerr != nil {
		return ApproveResult{PushID: id}, gerr
	}
	defer release()
	res := ApproveResult{PushID: id}
	note, err := requireNote(who, note, "approved")
	if err != nil {
		return res, err
	}
	if r.Outbox == nil {
		return res, errors.New("no forward outbox configured; approval would not be delivered")
	}
	h, err := r.DB.HeldPushByID(ctx, id)
	if err != nil {
		return res, err
	}
	if err := approvable(h); err != nil {
		return res, err
	}

	if r.upstreamURL(h.Repo) == "" {
		return res, fmt.Errorf("repo %q has no upstream configured", h.Repo)
	}
	if _, err := os.Stat(h.QuarantinePath); err != nil {
		return res, fmt.Errorf("quarantine for %s is gone, so the scanned objects cannot be forwarded: %w", id, err)
	}

	// One row per hold, keyed by the hold's id (id, id-1, ...): the refs of a
	// multi-ref push are approved one at a time and share a quarantine
	// directory, which the outbox keeps until the last of them is done.
	row := store.PendingForward{
		PushID:         h.ID,
		Repo:           h.Repo,
		QuarantinePath: h.QuarantinePath,
		Actor:          h.ActorUsername,
		Refs:           []store.ForwardRef{{Ref: h.Ref, OldRev: h.OldRev, NewRev: h.NewRev}},
		State:          store.ForwardPending,
		CreatedAt:      time.Now(),
	}
	row.NextAttemptAt = row.CreatedAt

	if err := r.decide(ctx, h, store.HeldApproved, who.ID, who.Username, via, note, &row); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// Lost a race with another reviewer: report what they did.
			if cur, gerr := r.DB.HeldPushByID(ctx, id); gerr == nil {
				if aerr := approvable(cur); aerr != nil {
					return res, aerr
				}
			}
		}
		return res, err
	}

	queued, err := r.DB.ForwardByID(ctx, h.ID)
	if err != nil {
		r.log().Error("approved push is queued but could not be read back; the retrier will deliver it",
			"push", h.ID, "error", err)
		return res, nil
	}
	res.Attempted = true
	res.Forward = r.Outbox.Attempt(context.WithoutCancel(ctx), queued, true)
	if res.Forward.Result != ResultForwarded {
		r.log().Warn("approved push not delivered yet; it stays queued",
			"push", h.ID, "result", res.Forward.Result, "detail", res.Forward.Detail)
	}
	return res, nil
}

// approvable classifies a hold: nil if it can still be approved,
// ErrAlreadyApproved if it was approved (queued or already forwarded), and
// ErrHoldConflict if it was rejected or expired.
func approvable(h store.HeldPush) error {
	switch h.State {
	case store.HeldPending:
		return nil
	case store.HeldApproved:
		return &AlreadyApprovedError{ID: h.ID}
	default:
		return fmt.Errorf("push %s is already %s: %w", h.ID, h.State, ErrHoldConflict)
	}
}

func (r *Reviewer) log() *slog.Logger {
	if r.Outbox != nil && r.Outbox.Log != nil {
		return r.Outbox.Log
	}
	return slog.Default()
}

// Reject discards a held push. Nothing is forwarded. A note is required,
// for the same reason as in Approve.
func (r *Reviewer) Reject(ctx context.Context, id string, who ReviewerIdentity, via, note string) error {
	release, gerr := enter(r.Gate)
	if gerr != nil {
		return gerr
	}
	defer release()
	note, err := requireNote(who, note, "rejected")
	if err != nil {
		return err
	}
	h, err := r.DB.HeldPushByID(ctx, id)
	if err != nil {
		return err
	}
	if err := r.decide(ctx, h, store.HeldRejected, who.ID, who.Username, via, note, nil); err != nil {
		return err
	}
	r.cleanup(ctx, h)
	return nil
}

// ExpireHold is a manual, attributed expiry of one held push: the reviewer
// gives up on it without approving or rejecting it. Nothing is forwarded and
// the quarantine repository is reclaimed. It shares expireHold with the
// age-based Expire, so both audit and resolve in exactly the same way.
//
// A note is required, by the same rule as Approve and Reject, and is checked
// before anything touches the database. Expiring an expired hold returns
// ErrAlreadyExpired and writes nothing; an approved or rejected one returns
// ErrHoldConflict.
func (r *Reviewer) ExpireHold(ctx context.Context, id string, who ReviewerIdentity, via, note string) error {
	release, gerr := enter(r.Gate)
	if gerr != nil {
		return gerr
	}
	defer release()
	note, err := requireNote(who, note, "expired")
	if err != nil {
		return err
	}
	h, err := r.DB.HeldPushByID(ctx, id)
	if err != nil {
		return err
	}
	if err := expirable(h); err != nil {
		return err
	}
	if err := r.expireHold(ctx, h, who.ID, who.Username, via, note); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// Lost a race with another reviewer: report what they did.
			if cur, gerr := r.DB.HeldPushByID(ctx, id); gerr == nil {
				if eerr := expirable(cur); eerr != nil {
					return eerr
				}
			}
		}
		return err
	}
	return nil
}

// expirable classifies a hold for ExpireHold: nil if it is pending,
// ErrAlreadyExpired if it was expired, and ErrHoldConflict if it was approved
// or rejected.
func expirable(h store.HeldPush) error {
	switch h.State {
	case store.HeldPending:
		return nil
	case store.HeldExpired:
		return &AlreadyExpiredError{ID: h.ID}
	default:
		return fmt.Errorf("push %s is already %s: %w", h.ID, h.State, ErrHoldConflict)
	}
}

// expireHold is the one place a hold is expired, for both ExpireHold and
// Expire: the audit entry is appended before the state change commits (a
// failed append rolls back and leaves the hold pending), and the quarantine
// is reclaimed only on success.
func (r *Reviewer) expireHold(ctx context.Context, h store.HeldPush, byUserID, actor, via, note string) error {
	if err := r.decide(ctx, h, store.HeldExpired, byUserID, actor, via, note, nil); err != nil {
		return err
	}
	r.cleanup(ctx, h)
	return nil
}

// Expire resolves pushes older than age and reclaims their quarantine
// repositories, so an unreviewed hold does not keep disk forever. It shares
// expireHold with ExpireHold (the manual, attributed path).
//
// Each push is audited and resolved on its own. If the audit entry cannot
// be written, that push (and the rest) stays pending and Expire returns
// the pushes it did resolve together with the error; the next call
// retries. No note is needed: the system is the actor.
func (r *Reviewer) Expire(ctx context.Context, age time.Duration) ([]store.HeldPush, error) {
	release, gerr := enter(r.Gate)
	if gerr != nil {
		return nil, gerr
	}
	defer release()
	stale, err := r.DB.PendingHeldPushesOlderThan(ctx, age)
	if err != nil {
		return nil, err
	}
	var done []store.HeldPush
	for _, h := range stale {
		err := r.expireHold(ctx, h, "", "system", "", "expired without review")
		if errors.Is(err, store.ErrNotFound) {
			continue // someone resolved it since we listed it
		}
		if err != nil {
			return done, err
		}
		done = append(done, h)
	}
	return done, nil
}

// requireNote checks the inputs every human decision needs and returns the
// trimmed note (see validateNote for the note rules). It runs before anything
// touches the database.
func requireNote(who ReviewerIdentity, note, verb string) (string, error) {
	if who.Username == "" {
		return "", errors.New("a reviewer is required, so the decision is attributable")
	}
	return validateNote(note, verb)
}

// decide claims the hold and writes the audit entry in one transaction.
//
// The audit entry is appended while the claim is open and the commit comes
// last, so a decision the log cannot record is rolled back: the hold stays
// pending and the caller does nothing further (no forward, no cleanup).
// This is the same fail-closed rule the push path follows.
//
// Remaining edge: if the COMMIT itself fails after the append, the log says
// decided but the row is still pending. It is logged loudly; see
// store.ResolveHeldPushWith.
//
// With fwd set (approvals) the outbox row is inserted in the same
// transaction, between the claim and the audit append.
func (r *Reviewer) decide(ctx context.Context, h store.HeldPush, state store.HeldState, byUserID, actor, via, note string, fwd *store.PendingForward) error {
	record := func() error { return r.record(h, string(state), actor, via, note) }
	var err error
	if fwd != nil {
		err = r.DB.ApproveHeldPush(ctx, h.ID, byUserID, note, *fwd, record)
	} else {
		err = r.DB.ResolveHeldPushWith(ctx, h.ID, state, byUserID, note, record)
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("push %s is already resolved or does not exist: %w", h.ID, err)
	case errors.Is(err, store.ErrCommitFailed):
		slog.Error("review decision was audited but could not be committed; the audit log says "+
			string(state)+" while the push is still pending",
			"push", h.ID, "error", err)
		return err
	default:
		return err
	}
}

// cleanup removes a quarantine repository once nothing needs it.
//
// Several refs of one push share a directory, so it is only safe to
// remove when no other pending hold and no queued forward (an approved
// sibling still being delivered) points at it. If that cannot be checked
// the repo is kept.
func (r *Reviewer) cleanup(ctx context.Context, h store.HeldPush) {
	used, err := r.DB.QuarantineInUse(ctx, h.QuarantinePath)
	if err != nil || used {
		return
	}
	os.RemoveAll(h.QuarantinePath)
}

// record appends the review decision to the audit log, so the trail
// shows who released a held push and not just that it was held. The actor
// is the reviewer's username, so a person can be identified from the log.
//
// A failure is returned, never swallowed: the caller is mid-transaction and
// rolls the decision back.
func (r *Reviewer) record(h store.HeldPush, verdict, actor, via, note string) error {
	if r.Audit == nil {
		return ErrAuditUnavailable
	}
	reasons := []string{"review: " + verdict}
	if note != "" {
		reasons = append(reasons, "note: "+note)
	}
	if via != "" {
		reasons = append(reasons, "via: "+via)
	}
	if _, err := r.Audit.Append(audit.Entry{
		PushID:       h.ID,
		Repo:         h.Repo,
		Ref:          DisplayRef(h.Ref),
		OldRev:       h.OldRev,
		NewRev:       h.NewRev,
		Actor:        actor,
		Verdict:      verdict,
		FindingCount: len(h.Findings),
		Reasons:      reasons,
	}); err != nil {
		return fmt.Errorf("%w: %w", ErrAuditUnavailable, err)
	}
	return nil
}

func (r *Reviewer) upstreamURL(repo string) string {
	if cfg, ok := r.Config.Repos[repo]; ok {
		return cfg.URL
	}
	return ""
}
