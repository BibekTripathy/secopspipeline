package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/metrics"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
	"github.com/BibekTripathy/SecOpsPipeline/internal/upstream"
)

const (
	// defaultMaxAttempts applies when the configuration leaves it unset.
	defaultMaxAttempts = 20
	// backoffBase doubles with each failed attempt, up to backoffCap.
	backoffBase = 30 * time.Second
	backoffCap  = time.Hour
	// retryConcurrency bounds how many repositories are retried at once.
	retryConcurrency = 4
)

// ForwardStore is the part of the store the outbox needs.
type ForwardStore interface {
	CreateForward(ctx context.Context, f store.PendingForward) error
	ForwardByID(ctx context.Context, pushID string) (store.PendingForward, error)
	ListForwards(ctx context.Context, state store.ForwardState) ([]store.PendingForward, error)
	ClaimForward(ctx context.Context, pushID string, now, until time.Time) (bool, error)
	UpdateForward(ctx context.Context, f store.PendingForward) error
	RequeueForward(ctx context.Context, pushID string, now time.Time) error
	DeleteForward(ctx context.Context, pushID string) error
	// QuarantineInUse reports whether a pending hold or another queued
	// forward still needs the repository at path.
	QuarantineInUse(ctx context.Context, path string) (bool, error)
}

// Result is how one forward attempt ended.
type Result string

const (
	// ResultForwarded: every ref landed and the push was cleaned up.
	ResultForwarded Result = "forwarded"
	// ResultFailed: the push stays queued and will be tried again.
	ResultFailed Result = "failed"
	// ResultAbandoned: the push is dead and needs an operator.
	ResultAbandoned Result = "abandoned"
	// ResultSkipped: nothing was attempted (see Detail).
	ResultSkipped Result = "skipped"
)

// ForwardOutcome reports what happened to one queued push.
type ForwardOutcome struct {
	PushID   string
	Repo     string
	Result   Result
	Attempts int
	Detail   string
}

// RetryFilter selects which queued pushes Retry looks at.
type RetryFilter struct {
	// PushID retries exactly this push, due or not, dead or not.
	PushID string
	// IncludeDead re-queues dead pushes (with a fresh attempt budget) and
	// retries them along with the pending ones that are due.
	IncludeDead bool
	// Now is the clock; zero means time.Now.
	Now time.Time
}

// Outbox delivers released pushes to the upstream and keeps the ones that
// cannot be delivered yet.
//
// A released push is queued before the first attempt and deleted only when
// every ref has landed, so a push the developer was told succeeded is never
// lost to a failed or cancelled forward. It works against the database and
// the quarantine repositories directly, so the CLI can drive it without the
// gateway process.
type Outbox struct {
	Config  *config.Config
	Store   ForwardStore
	Pusher  Pusher
	Audit   *audit.Log
	Metrics *metrics.Registry
	Log     *slog.Logger
	// Gate, when set, is entered once by Retry for the whole pass. Nil in
	// normal mode.
	Gate Gate
}

// Outbox returns the gateway's outbox. Forwards is nil-safe: with no store
// the outbox still attempts delivery but cannot queue a retry.
func (g *Gateway) Outbox() *Outbox {
	o := &Outbox{Config: g.Config, Pusher: g.Pusher, Audit: g.Audit, Metrics: g.Metrics, Log: g.Log, Gate: g.Gate}
	if g.Forwards != nil {
		o.Store = g.Forwards
	}
	return o
}

// Attempt sends the refs of row that have not landed yet.
//
// With tracked set the row is leased first and its outcome saved: deleted
// on success, rescheduled with backoff on failure, or marked dead. Untracked
// (the row could not be written) it just tries once and, on failure, leaves
// the quarantine repo on disk rather than deleting the only copy.
//
// Attempt does NOT enter the Gate: it only ever runs inside an operation
// that already did (Gateway.Receive, Reviewer.Approve, Outbox.Retry), and a
// nested Enter could be refused half way through that operation.
//
// ctx cancellation is treated as shutdown, not as an upstream failure: the
// attempt is not counted. Callers that must finish regardless (a push whose
// client disconnected) pass a context detached from the request.
func (o *Outbox) Attempt(ctx context.Context, row store.PendingForward, tracked bool) ForwardOutcome {
	out := ForwardOutcome{PushID: row.PushID, Repo: row.Repo, Attempts: row.Attempts}
	skip := func(why string) ForwardOutcome { out.Result, out.Detail = ResultSkipped, why; return out }

	if err := ctx.Err(); err != nil {
		return skip("interrupted: " + err.Error())
	}
	// Writes after the push must land even if ctx is cancelled mid-push.
	dbctx := context.WithoutCancel(ctx)

	if tracked {
		blocker, err := o.olderPending(ctx, row)
		if err != nil {
			return skip("check ordering: " + err.Error())
		}
		if blocker != "" {
			return skip("waiting for older push " + blocker + " on the same ref")
		}
		now := time.Now()
		ok, err := o.Store.ClaimForward(ctx, row.PushID, now, now.Add(o.lease()))
		if err != nil {
			return skip(err.Error())
		}
		if !ok {
			return skip("claimed by another worker or no longer pending")
		}
	}

	attempt := row.Attempts + 1
	out.Attempts = attempt

	var (
		fatal   string
		lastErr error
		nonFF   bool
	)
	url := o.upstreamURL(row.Repo)
	if url == "" {
		fatal = fmt.Sprintf("no upstream is configured for repo %q", row.Repo)
	} else if _, err := os.Stat(row.QuarantinePath); err != nil {
		fatal = "the quarantine repository is gone, so the scanned objects cannot be forwarded"
		lastErr = err
	}

	if fatal == "" {
		pctx := ctx
		if t := o.Config.Upstream.ForwardTimeout; t > 0 {
			var cancel context.CancelFunc
			pctx, cancel = context.WithTimeout(ctx, t)
			defer cancel()
		}
		for i := range row.Refs {
			r := &row.Refs[i]
			if r.Done {
				continue
			}
			err := o.Pusher.Push(pctx, row.QuarantinePath, url, r.Ref, r.NewRev)
			switch {
			case err == nil:
				r.Done = true
				o.record(row, *r, "forwarded", attempt)
				o.observe("ok")
			case ctx.Err() != nil:
				// Shutting down: save progress, release the lease, and
				// leave the attempt uncounted.
				if tracked {
					o.save(dbctx, row)
				}
				return skip("interrupted: " + ctx.Err().Error())
			default:
				lastErr = err
				if errors.Is(err, upstream.ErrNonFastForward) {
					nonFF = true
				}
				o.Log.Error("forward ref", "push", row.PushID, "repo", row.Repo,
					"ref", DisplayRef(r.Ref), "attempt", attempt, "error", DisplayError(err))
			}
		}
	}

	var undone []int
	for i, r := range row.Refs {
		if !r.Done {
			undone = append(undone, i)
		}
	}

	if len(undone) == 0 {
		return o.complete(dbctx, row, tracked, out)
	}

	row.Attempts = attempt
	row.LastError = ""
	if lastErr != nil {
		row.LastError = DisplayError(lastErr)
	}

	var dead string
	switch {
	case fatal != "":
		dead = fatal
	case nonFF:
		dead = "upstream moved on and rejected a non-fast-forward update; the gateway never force-pushes"
	case attempt >= o.maxAttempts():
		dead = fmt.Sprintf("gave up after %d attempts", attempt)
	}

	if dead != "" {
		row.State = store.ForwardDead
		for _, i := range undone {
			o.record(row, row.Refs[i], "forward_abandoned", attempt, "reason: "+dead)
			o.observe("abandoned")
		}
		out.Result, out.Detail = ResultAbandoned, dead
		if row.LastError != "" {
			out.Detail += ": " + row.LastError
		}
		o.Log.Error("forward abandoned; the push is kept for an operator",
			"push", row.PushID, "repo", row.Repo, "reason", dead, "error", row.LastError)
	} else {
		row.NextAttemptAt = time.Now().Add(backoff(attempt))
		for _, i := range undone {
			o.record(row, row.Refs[i], "forward_failed", attempt)
			o.observe("failed")
		}
		out.Result, out.Detail = ResultFailed, row.LastError
		o.Log.Warn("forward failed; will retry", "push", row.PushID, "repo", row.Repo,
			"attempt", attempt, "next_attempt_at", row.NextAttemptAt, "error", row.LastError)
	}

	if tracked {
		o.save(dbctx, row)
	} else {
		o.Log.Error("push could not be queued for retry; quarantine repo kept",
			"push", row.PushID, "path", row.QuarantinePath)
	}
	return out
}

// complete cleans up after a push whose every ref has landed. The row goes
// first: if it cannot be deleted the quarantine repo is kept, and the retry
// that follows is a harmless no-op push.
//
// The quarantine repo is only removed when nothing else needs it. Approved
// refs of one held push are separate forwards sharing a directory, so the
// first to land must leave it for a sibling that is still pending or being
// retried; whoever finishes last removes it. If that cannot be checked the
// repo is kept: leftover disk is cheap, a missing repo is not.
func (o *Outbox) complete(ctx context.Context, row store.PendingForward, tracked bool, out ForwardOutcome) ForwardOutcome {
	out.Result = ResultForwarded
	if tracked {
		if err := o.Store.DeleteForward(ctx, row.PushID); err != nil {
			o.Log.Error("delete forward row; quarantine repo kept", "push", row.PushID, "error", err)
			return out
		}
	}
	if tracked {
		used, err := o.Store.QuarantineInUse(ctx, row.QuarantinePath)
		if err != nil {
			o.Log.Warn("check quarantine use; repo kept", "push", row.PushID, "error", err)
			return out
		}
		if used {
			return out
		}
	}
	if err := os.RemoveAll(row.QuarantinePath); err != nil {
		o.Log.Warn("remove quarantine repo", "push", row.PushID, "error", err)
	}
	return out
}

// save persists an attempt's outcome, which also releases the lease.
func (o *Outbox) save(ctx context.Context, row store.PendingForward) {
	if err := o.Store.UpdateForward(ctx, row); err != nil {
		o.Log.Error("save forward state", "push", row.PushID, "error", err)
	}
}

// Retry attempts the queued pushes the filter selects and reports each.
//
// Pushes to different repositories are retried concurrently (bounded);
// within a repository they go oldest first, and a push waits while an older
// pending push still has a ref in common with it, so refs never move
// backwards.
//
// With a Gate set, the whole pass runs inside one Enter. A refusal returns
// ErrResetting with no row touched, no attempt counted and nothing audited.
func (o *Outbox) Retry(ctx context.Context, f RetryFilter) ([]ForwardOutcome, error) {
	release, err := enter(o.Gate)
	if err != nil {
		return nil, err
	}
	defer release()
	if o.Store == nil {
		return nil, errors.New("no forward store configured")
	}
	now := f.Now
	if now.IsZero() {
		now = time.Now()
	}

	var rows []store.PendingForward
	if f.PushID != "" {
		if _, err := o.Store.ForwardByID(ctx, f.PushID); err != nil {
			return nil, fmt.Errorf("push %s: %w", f.PushID, err)
		}
		if err := o.Store.RequeueForward(ctx, f.PushID, now); err != nil {
			return nil, err
		}
		row, err := o.Store.ForwardByID(ctx, f.PushID)
		if err != nil {
			return nil, err
		}
		rows = []store.PendingForward{row}
	} else {
		if f.IncludeDead {
			dead, err := o.Store.ListForwards(ctx, store.ForwardDead)
			if err != nil {
				return nil, err
			}
			for _, d := range dead {
				if err := o.Store.RequeueForward(ctx, d.PushID, now); err != nil {
					return nil, err
				}
			}
		}
		pending, err := o.Store.ListForwards(ctx, store.ForwardPending)
		if err != nil {
			return nil, err
		}
		for _, r := range pending {
			if !r.NextAttemptAt.After(now) {
				rows = append(rows, r)
			}
		}
	}

	// Group by repo, keeping oldest-first order inside each group.
	groups := map[string][]int{}
	var order []string
	for i, r := range rows {
		if _, ok := groups[r.Repo]; !ok {
			order = append(order, r.Repo)
		}
		groups[r.Repo] = append(groups[r.Repo], i)
	}

	outcomes := make([]ForwardOutcome, len(rows))
	sem := make(chan struct{}, retryConcurrency)
	var wg sync.WaitGroup
	for _, repo := range order {
		wg.Add(1)
		sem <- struct{}{}
		go func(idxs []int) {
			defer wg.Done()
			defer func() { <-sem }()
			for _, i := range idxs {
				outcomes[i] = o.Attempt(ctx, rows[i], true)
			}
		}(groups[repo])
	}
	wg.Wait()
	return outcomes, nil
}

// Run retries due pushes now and then every interval until ctx ends. A
// push left pending by a previous run is resumed by the first pass.
func (o *Outbox) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		outcomes, err := o.Retry(ctx, RetryFilter{})
		if errors.Is(err, ErrResetting) {
			o.Log.Info("forward retry skipped: demo is resetting; waiting for the next tick")
		} else if err != nil {
			o.Log.Error("retry forwards", "error", err)
		}
		for _, oc := range outcomes {
			if oc.Result != ResultSkipped {
				o.Log.Info("forward retried", "push", oc.PushID, "repo", oc.Repo,
					"result", oc.Result, "attempts", oc.Attempts)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// olderPending returns the id of an older pending push that has a ref in
// common with row, or "" if row is free to go.
func (o *Outbox) olderPending(ctx context.Context, row store.PendingForward) (string, error) {
	pending, err := o.Store.ListForwards(ctx, store.ForwardPending)
	if err != nil {
		return "", err
	}
	mine := map[string]bool{}
	for _, r := range row.Refs {
		if !r.Done {
			mine[r.Ref] = true
		}
	}
	for _, other := range pending {
		if other.PushID == row.PushID || other.Repo != row.Repo {
			continue
		}
		older := other.CreatedAt.Before(row.CreatedAt) ||
			(other.CreatedAt.Equal(row.CreatedAt) && other.PushID < row.PushID)
		if !older {
			continue
		}
		for _, r := range other.Refs {
			if !r.Done && mine[r.Ref] {
				return other.PushID, nil
			}
		}
	}
	return "", nil
}

// record audits one ref's forward outcome. The verdict was already
// recorded and the developer told, so a failure here is logged only.
func (o *Outbox) record(row store.PendingForward, r store.ForwardRef, event string, attempt int, reasons ...string) {
	if o.Audit == nil {
		return
	}
	if event != "forwarded" && row.LastError != "" {
		reasons = append(reasons, "error: "+row.LastError)
	}
	_, err := o.Audit.Append(audit.Entry{
		PushID:  row.PushID,
		Repo:    row.Repo,
		Ref:     DisplayRef(r.Ref),
		OldRev:  r.OldRev,
		NewRev:  r.NewRev,
		Actor:   row.Actor,
		Verdict: event,
		Reasons: reasons,
		Attempt: attempt,
	})
	if err != nil {
		o.Log.Error("append forward audit entry", "push", row.PushID, "event", event, "error", err)
	}
}

func (o *Outbox) observe(result string) {
	if o.Metrics != nil {
		o.Metrics.ObserveForward(result)
	}
}

func (o *Outbox) upstreamURL(repo string) string {
	if r, ok := o.Config.Repos[repo]; ok {
		return r.URL
	}
	return ""
}

func (o *Outbox) maxAttempts() int {
	if n := o.Config.Upstream.ForwardMaxAttempts; n > 0 {
		return n
	}
	return defaultMaxAttempts
}

// lease is how long a claimed row stays claimed: one attempt's timeout
// plus slack, so a crashed worker's claim lapses on its own.
func (o *Outbox) lease() time.Duration {
	return o.Config.Upstream.ForwardTimeout + time.Minute
}

// backoff is the wait before the next attempt: 30s, 1m, 2m, ... capped at 1h.
func backoff(attempt int) time.Duration {
	d := backoffBase
	for i := 1; i < attempt && d < backoffCap; i++ {
		d *= 2
	}
	return min(d, backoffCap)
}
