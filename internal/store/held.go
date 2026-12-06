package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
)

// HeldState is where a parked push has got to.
type HeldState string

const (
	HeldPending  HeldState = "pending"
	HeldApproved HeldState = "approved"
	HeldRejected HeldState = "rejected"
	HeldExpired  HeldState = "expired"
)

// HeldPush is a push parked by a `hold` verdict, waiting on a reviewer.
//
// The quarantine repository behind QuarantinePath is deliberately kept on
// disk: approving means forwarding the exact objects that were scanned,
// not trusting the developer to push the same thing again.
type HeldPush struct {
	ID             string
	Repo           string
	Ref            string
	OldRev         string
	NewRev         string
	ActorUserID    string
	ActorUsername  string
	QuarantinePath string
	Findings       []finding.Finding
	Reasons        []string
	CreatedAt      time.Time
	State          HeldState
	ResolvedAt     *time.Time
	ResolvedBy     string
	ResolutionNote string
}

// Age is how long the push has been waiting.
func (h HeldPush) Age() time.Duration { return time.Since(h.CreatedAt) }

// CreateHeldPush records a parked push.
func (db *DB) CreateHeldPush(ctx context.Context, h HeldPush) error {
	findings, err := json.Marshal(h.Findings)
	if err != nil {
		return fmt.Errorf("encode findings: %w", err)
	}
	reasons, err := json.Marshal(h.Reasons)
	if err != nil {
		return fmt.Errorf("encode reasons: %w", err)
	}
	if h.CreatedAt.IsZero() {
		h.CreatedAt = time.Now().UTC()
	}
	if h.State == "" {
		h.State = HeldPending
	}

	_, err = db.sql.ExecContext(ctx,
		`INSERT INTO held_pushes
		   (id, repo, ref, old_rev, new_rev, actor_user_id, quarantine_path,
		    findings_json, reasons_json, created_at, state)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		h.ID, h.Repo, h.Ref, h.OldRev, h.NewRev, h.ActorUserID, h.QuarantinePath,
		string(findings), string(reasons),
		h.CreatedAt.Format(time.RFC3339Nano), string(h.State))
	if err != nil {
		return fmt.Errorf("record held push %s: %w", h.ID, err)
	}
	return nil
}

// HeldPushByID returns one parked push.
func (db *DB) HeldPushByID(ctx context.Context, id string) (HeldPush, error) {
	row := db.sql.QueryRowContext(ctx, heldSelect+` WHERE h.id = ?`, id)
	return scanHeld(row)
}

// ListHeldPushes returns parked pushes, newest first. An empty state
// returns every state.
func (db *DB) ListHeldPushes(ctx context.Context, state HeldState) ([]HeldPush, error) {
	query := heldSelect
	args := []any{}
	if state != "" {
		query += ` WHERE h.state = ?`
		args = append(args, string(state))
	}
	query += ` ORDER BY h.created_at DESC`

	rows, err := db.sql.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list held pushes: %w", err)
	}
	defer rows.Close()

	var out []HeldPush
	for rows.Next() {
		h, err := scanHeldRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// ErrCommitFailed marks a ResolveHeldPushWith whose callback succeeded but
// whose COMMIT did not: whatever the callback recorded outside the
// database (an audit entry) now claims a decision the row does not hold.
var ErrCommitFailed = errors.New("commit failed after the decision was recorded")

// ResolveHeldPush moves a pending push to a terminal state.
//
// The update is conditional on the push still being pending, so two
// reviewers acting at once cannot both believe they decided it: the
// second gets ErrNotFound rather than silently overwriting the first.
func (db *DB) ResolveHeldPush(ctx context.Context, id string, state HeldState, byUserID, note string) error {
	return db.ResolveHeldPushWith(ctx, id, state, byUserID, note, nil)
}

// ResolveHeldPushWith is ResolveHeldPush with a step that must succeed
// before the decision becomes visible.
//
// The push is claimed inside a transaction, inTx runs while that
// transaction is open (holding the claim, so no one else can resolve the
// push meanwhile), and only then is it committed. If inTx fails the
// transaction is rolled back, the push stays pending and inTx's error is
// returned unchanged. The reviewer uses this to write the audit entry:
// a decision that cannot be recorded must not take effect.
//
// If the claim affects no rows (already resolved, or no such push) it
// returns ErrNotFound without calling inTx, so nothing is recorded for a
// decision that did not happen.
//
// Remaining edge: if COMMIT itself fails after inTx succeeded, the error
// wraps ErrCommitFailed; the audit log then says "decided" while the row
// is still pending. That is rare (the claim already held the write lock)
// and the safe direction: nothing was released, and a retry just records
// a second entry. Callers should log it loudly.
func (db *DB) ResolveHeldPushWith(ctx context.Context, id string, state HeldState, byUserID, note string, inTx func() error) error {
	return db.resolveHeld(ctx, id, state, byUserID, note, nil, inTx)
}

// ApproveHeldPush approves a pending hold and queues its forward in the same
// transaction as the claim, then runs inTx (the audit entry) before the
// commit, exactly as ResolveHeldPushWith does.
//
// Because the forward row and the "approved" state commit together, an
// approved hold always has a row in the outbox: a crash cannot leave a push
// approved but never delivered. If the id is already queued the insert is
// ignored (see EnqueueForward) and the approval still stands.
func (db *DB) ApproveHeldPush(ctx context.Context, id, byUserID, note string, fwd PendingForward, inTx func() error) error {
	return db.resolveHeld(ctx, id, HeldApproved, byUserID, note, &fwd, inTx)
}

// resolveHeld implements ResolveHeldPushWith; fwd, if set, is queued inside
// the transaction after the claim succeeds.
func (db *DB) resolveHeld(ctx context.Context, id string, state HeldState, byUserID, note string, fwd *PendingForward, inTx func() error) error {
	if state != HeldApproved && state != HeldRejected && state != HeldExpired {
		return fmt.Errorf("cannot resolve a push to state %q", state)
	}

	var resolver any
	if byUserID != "" {
		resolver = byUserID
	}

	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("resolve held push %s: %w", id, err)
	}
	defer tx.Rollback() // no-op once committed

	res, err := tx.ExecContext(ctx,
		`UPDATE held_pushes
		    SET state = ?, resolved_at = ?, resolved_by = ?, resolution_note = ?
		  WHERE id = ? AND state = ?`,
		string(state), time.Now().UTC().Format(time.RFC3339Nano), resolver, note,
		id, string(HeldPending))
	if err != nil {
		return fmt.Errorf("resolve held push %s: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if fwd != nil {
		if _, err := insertForward(ctx, tx, *fwd); err != nil {
			return err
		}
	}
	if inTx != nil {
		if err := inTx(); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("resolve held push %s: %w: %v", id, ErrCommitFailed, err)
	}
	return nil
}

// PendingHeldPushesOlderThan returns pending pushes created more than age
// ago, without changing them.
func (db *DB) PendingHeldPushesOlderThan(ctx context.Context, age time.Duration) ([]HeldPush, error) {
	cutoff := time.Now().UTC().Add(-age)

	rows, err := db.sql.QueryContext(ctx,
		heldSelect+` WHERE h.state = ? AND h.created_at < ?`,
		string(HeldPending), cutoff.Format(time.RFC3339Nano))
	if err != nil {
		return nil, fmt.Errorf("find expired held pushes: %w", err)
	}
	defer rows.Close()
	var stale []HeldPush
	for rows.Next() {
		h, err := scanHeldRows(rows)
		if err != nil {
			return nil, err
		}
		stale = append(stale, h)
	}
	return stale, rows.Err()
}

// ExpireHeldPushes marks pending pushes older than age as expired and
// returns them, so their quarantine repositories can be reclaimed.
//
// Without this a held push nobody reviews keeps a quarantine repository
// on disk forever.
func (db *DB) ExpireHeldPushes(ctx context.Context, age time.Duration) ([]HeldPush, error) {
	stale, err := db.PendingHeldPushesOlderThan(ctx, age)
	if err != nil {
		return nil, err
	}

	for _, h := range stale {
		if err := db.ResolveHeldPush(ctx, h.ID, HeldExpired, "", "expired without review"); err != nil &&
			!errors.Is(err, ErrNotFound) {
			return nil, err
		}
	}
	return stale, nil
}

const heldSelect = `
SELECT h.id, h.repo, h.ref, h.old_rev, h.new_rev, h.actor_user_id,
       COALESCE(u.username, ''), h.quarantine_path, h.findings_json,
       h.reasons_json, h.created_at, h.state, h.resolved_at,
       COALESCE(h.resolved_by, ''), h.resolution_note
  FROM held_pushes h
  LEFT JOIN users u ON u.id = h.actor_user_id`

type scanner interface {
	Scan(dest ...any) error
}

func scanHeld(row *sql.Row) (HeldPush, error) {
	h, err := scanHeldFrom(row)
	if errors.Is(err, sql.ErrNoRows) {
		return HeldPush{}, ErrNotFound
	}
	return h, err
}

func scanHeldRows(rows *sql.Rows) (HeldPush, error) { return scanHeldFrom(rows) }

func scanHeldFrom(s scanner) (HeldPush, error) {
	var (
		h                 HeldPush
		findings, reasons string
		created, state    string
		resolved          sql.NullString
	)
	err := s.Scan(&h.ID, &h.Repo, &h.Ref, &h.OldRev, &h.NewRev, &h.ActorUserID,
		&h.ActorUsername, &h.QuarantinePath, &findings, &reasons, &created,
		&state, &resolved, &h.ResolvedBy, &h.ResolutionNote)
	if err != nil {
		return h, err
	}

	if err := json.Unmarshal([]byte(findings), &h.Findings); err != nil {
		return h, fmt.Errorf("decode findings for %s: %w", h.ID, err)
	}
	if err := json.Unmarshal([]byte(reasons), &h.Reasons); err != nil {
		return h, fmt.Errorf("decode reasons for %s: %w", h.ID, err)
	}
	if h.CreatedAt, err = time.Parse(time.RFC3339Nano, created); err != nil {
		return h, fmt.Errorf("parse created_at for %s: %w", h.ID, err)
	}
	h.State = HeldState(state)
	if h.ResolvedAt, err = parseTime(resolved); err != nil {
		return h, err
	}
	return h, nil
}

// WipeDemo deletes every held push and every queued forward in one
// transaction and returns how many rows of each went. Users and tokens are
// left alone. It exists for the demo reset and must never run elsewhere.
func (db *DB) WipeDemo(ctx context.Context) (holds, forwards int, err error) {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("wipe demo: %w", err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM pending_forwards`)
	if err != nil {
		return 0, 0, fmt.Errorf("wipe demo: forwards: %w", err)
	}
	f, _ := res.RowsAffected()
	res, err = tx.ExecContext(ctx, `DELETE FROM held_pushes`)
	if err != nil {
		return 0, 0, fmt.Errorf("wipe demo: holds: %w", err)
	}
	h, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("wipe demo: %w", err)
	}
	return int(h), int(f), nil
}
