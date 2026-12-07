// Package gateway is the orchestrator: it owns the path a push takes from
// arriving on the wire to being forwarded, rejected or parked.
//
// The sequence for one push is:
//
//	receive-pack writes the packfile into a quarantine repo
//	  -> pre-receive hook asks us for a verdict
//	     -> describe the push (new commits, changed files)
//	     -> run every scanner plugin in parallel
//	     -> evaluate the policy
//	     -> write a SARIF report and an audit entry
//	  -> hook exits 0 or 1, git tells the developer
//	receive-pack returns; a released push is forwarded upstream
//
// Nothing here parses the git wire protocol. That is deliberate: git is
// better at it, and keeping the gateway out of the protocol means a bug in
// our code cannot corrupt a push, only reject it.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/baseline"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gitutil"
	"github.com/BibekTripathy/SecOpsPipeline/internal/hook"
	"github.com/BibekTripathy/SecOpsPipeline/internal/metrics"
	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
	"github.com/BibekTripathy/SecOpsPipeline/internal/quarantine"
	"github.com/BibekTripathy/SecOpsPipeline/internal/sarif"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// Version is stamped into SARIF reports. Set at build time via -ldflags.
var Version = "dev"

// ErrResetting is returned, before anything is touched, by an operation that
// the demo's reset gate refused because a reset is running or pending. Front
// ends map it to "try again in a minute" (HTTP 503 with Retry-After).
var ErrResetting = errors.New("demo is resetting; try again in a minute")

// Gate keeps top-level operations from overlapping a demo reset. Enter
// returns a release function, or ErrResetting (or any error) when the
// operation must not start. demo.Gate satisfies it; nil means no gating.
//
// Enter exactly once per top-level operation and never nested: a nested Enter
// is refused if the reset marker appeared after the outer one, which would
// abort an operation half way.
type Gate interface {
	Enter() (release func(), err error)
}

// enter takes the gate if there is one. A refusal that is a reset is
// reported as ErrResetting whatever error type the gate used.
func enter(g Gate) (release func(), err error) {
	if g == nil {
		return func() {}, nil
	}
	release, err = g.Enter()
	var r interface{ Resetting() bool }
	if err != nil && errors.As(err, &r) && r.Resetting() {
		return nil, ErrResetting
	}
	return release, err
}

// HeldStore persists pushes awaiting review. It is an interface so the
// gateway does not depend on the whole store package.
type HeldStore interface {
	CreateHeldPush(ctx context.Context, h store.HeldPush) error
}

// Pusher forwards one ref from a quarantine repo to an upstream remote.
// *upstream.Pusher is the production implementation; it is an interface so
// tests can observe the context and inject failures.
type Pusher interface {
	Push(ctx context.Context, quarantinePath, upstreamURL, ref, newRev string) error
}

// Gateway wires the pieces together.
type Gateway struct {
	Config *config.Config
	// Policies resolves which policy applies to each repository.
	Policies   *policy.Set
	Scanners   *scanner.Registry
	Quarantine *quarantine.Manager
	Pusher     Pusher
	Audit      *audit.Log
	Log        *slog.Logger
	// Forwards queues released pushes until the upstream accepts them. Nil
	// still forwards once, but a failure cannot be retried.
	Forwards ForwardStore
	// Held records pushes parked by a hold verdict. Nil disables the
	// hold flow, and a hold then behaves as a block.
	Held HeldStore
	// Baselines resolves a repository's accepted findings. Nil
	// suppresses nothing.
	Baselines *baseline.Set
	// Metrics is optional; nil disables instrumentation.
	Metrics *metrics.Registry
	// BinaryPath is this executable, installed as the pre-receive hook.
	BinaryPath string
	// Gate, when set, is entered once for the whole of Advertise and of
	// Receive (the push, its hook decision and its forward attempt). Nil in
	// normal mode.
	Gate Gate
	// Admit, when set (demo mode only), is asked before any scanning whether
	// a push may be considered at all. A non-nil error refuses the push: its
	// text reaches the pusher as `remote:` lines, nothing is scanned or
	// audited, and the push is rejected. Nil in normal mode.
	Admit func(ctx context.Context, repo string, id auth.Identity, updates []hook.RefUpdate) error

	// inflight tracks pushes between the HTTP handler creating a quarantine
	// and the hook asking about it. The hook only knows a push id, so this
	// is how it finds the rest of the context.
	mu       sync.Mutex
	inflight map[string]*inflightPush
}

type inflightPush struct {
	push     *quarantine.Push
	identity auth.Identity
	decision policy.Decision
	decided  bool
	// findings is what the scanners reported, kept so a held push can be
	// shown to a reviewer without scanning again.
	findings []finding.Finding
	// updates is the ref list the hook reported, so a released push
	// forwards every ref it actually touched rather than an assumed one.
	updates []hook.RefUpdate
}

// New prepares a gateway.
func New(g *Gateway) *Gateway {
	g.inflight = map[string]*inflightPush{}
	return g
}

// Advertise implements githttp.PushHandler. It advertises the refs the
// upstream mirror already has, so the client sends only new objects.
func (g *Gateway) Advertise(ctx context.Context, repo string, w io.Writer) error {
	release, err := enter(g.Gate)
	if err != nil {
		return err
	}
	defer release()
	if g.upstreamURL(repo) == "" {
		return fmt.Errorf("repo %q has no upstream configured", repo)
	}
	mirror, err := g.Quarantine.EnsureMirror(ctx, repo, g.upstreamURL(repo))
	if err != nil {
		return err
	}
	// Stale is acceptable: it only widens the range that gets scanned.
	if err := g.Quarantine.Refresh(ctx, repo); err != nil {
		g.Log.Warn("upstream refresh failed; advertising stale mirror", "repo", repo, "error", err)
	}
	cmd := exec.CommandContext(ctx, "git", "receive-pack", "--stateless-rpc", "--advertise-refs", mirror)
	cmd.Stdout = w
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("advertise refs for %s: %w", repo, err)
	}
	return nil
}

// Receive implements githttp.PushHandler: quarantine, let git run, forward.
//
// With a Gate set it is entered first, before the body is read or anything
// touches disk, and held until the push (including the synchronous forward
// attempt) is completely recorded. A refusal returns ErrResetting.
func (g *Gateway) Receive(ctx context.Context, id auth.Identity, repo string, body io.Reader, w io.Writer) error {
	release, err := enter(g.Gate)
	if err != nil {
		return err
	}
	defer release()
	// Defense in depth: the transport already rejects unconfigured repos,
	// but nothing may touch disk for one.
	if g.upstreamURL(repo) == "" {
		return fmt.Errorf("repo %q has no upstream configured", repo)
	}
	// No refresh here, on purpose. git push always calls info/refs (Advertise,
	// which refreshes) immediately before receive-pack. Fetching again now
	// could move the mirror between the advertisement and the push, so the
	// client's old-oids would no longer match the quarantine and receive-pack
	// would reject the push. A stale mirror only widens the scanned range.
	mirror, err := g.Quarantine.EnsureMirror(ctx, repo, g.upstreamURL(repo))
	if err != nil {
		return err
	}

	push, err := g.Quarantine.Begin(ctx, repo, mirror)
	if err != nil {
		return err
	}

	if err := hook.Install(push.Path, g.BinaryPath, g.Config.SocketPath(), push.ID); err != nil {
		push.Close()
		return err
	}

	g.register(push, id)

	// receive-pack runs the hook, which calls Decide; by the time it
	// returns the verdict is recorded.
	rpErr := g.runReceivePack(ctx, push.Path, body, w)

	state := g.take(push.ID)
	if state == nil {
		push.Close()
		return fmt.Errorf("push %s: no verdict was recorded", push.ID)
	}

	switch {
	case !state.decided:
		// receive-pack failed before the hook ran: a malformed packfile, a
		// disconnected client. Nothing was forwarded, which is the safe
		// outcome.
		push.Close()
		if rpErr != nil {
			return fmt.Errorf("push %s rejected before scanning: %w", push.ID, rpErr)
		}
		return nil

	case state.decision.Verdict == policy.Release:
		if err := g.release(ctx, push, repo, state); err != nil {
			return err
		}

	case state.decision.Verdict == policy.Hold:
		// The quarantine repo is kept: approving the push later means
		// forwarding these exact objects, not trusting a re-push.
		if err := g.recordHold(ctx, push, repo, state); err != nil {
			// Nothing was forwarded, so the safe state is preserved, but
			// a hold nobody can find is a quarantine repo leaked to disk.
			g.Log.Error("record held push", "push", push.ID, "repo", repo, "error", err)
			push.Close()
			break
		}
		g.Log.Info("push held for review", "push", push.ID, "repo", repo,
			"actor", state.identity.User.Username)

	default:
		push.Close()
	}

	return rpErr
}

// runReceivePack hands the request body to git and streams its response back.
func (g *Gateway) runReceivePack(ctx context.Context, repoPath string, body io.Reader, w io.Writer) error {
	cmd := exec.CommandContext(ctx, "git", "receive-pack", "--stateless-rpc", repoPath)
	cmd.Stdin = body
	cmd.Stdout = w
	cmd.Stderr = os.Stderr
	// The hook needs these; receive-pack passes its environment through.
	cmd.Env = append(os.Environ(),
		hook.EnvSocket+"="+g.Config.SocketPath(),
	)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("receive-pack: %w", err)
	}
	return nil
}

// Decide is the hook callback: scan the quarantined push and answer.
func (g *Gateway) Decide(ctx context.Context, req hook.Request) hook.Response {
	state := g.lookup(req.PushID)
	if state == nil {
		return hook.Response{Err: "unknown push; the gateway may have restarted"}
	}

	// Admission comes first: a refused push is neither scanned nor audited.
	// It is recorded as decided (blocked, no findings) so Receive treats it
	// as an ordinary rejection rather than a push that never reached the hook.
	if g.Admit != nil {
		if err := g.Admit(ctx, state.push.Repo, state.identity, req.Updates); err != nil {
			g.Log.Info("push refused at admission", "push", req.PushID, "repo", state.push.Repo,
				"reason", DisplayError(err))
			g.setDecision(req.PushID, policy.Decision{Verdict: policy.Block, Reasons: []string{err.Error()}}, req.Updates, nil)
			return hook.Response{Verdict: policy.Block, Message: err.Error()}
		}
	}

	if g.Config.Scan.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, g.Config.Scan.Timeout)
		defer cancel()
	}

	started := time.Now()

	var (
		all        []finding.Finding
		suppressed []baseline.Suppressed
		scanErrs   int
		verdict    = policy.Release
		reasons    []string
	)

	pol := g.Policies.For(state.push.Repo)

	git := gitutil.Repo{
		Path:                state.push.Path,
		ObjectDir:           req.ObjectDir,
		AlternateObjectDirs: req.AlternateObjectDirs,
	}

	// One git process serves every plugin's blob reads for this push.
	// Opening it per file instead costs two process spawns per changed
	// file, which dominates the scan on any push of size.
	blobs, err := gitutil.NewBlobReader(ctx, git)
	if err != nil {
		g.Log.Error("open blob reader", "push", req.PushID, "error", err)
		return hook.Response{Err: "could not read the pushed objects"}
	}
	defer func() {
		if err := blobs.Close(); err != nil {
			g.Log.Warn("close blob reader", "push", req.PushID, "error", err)
		}
	}()

	for _, u := range req.Updates {
		target, err := g.describe(ctx, state.push, git, u)
		if err != nil {
			g.Log.Error("describe push", "push", req.PushID, "error", err)
			return hook.Response{Err: "could not read the pushed commits"}
		}

		target.Blobs = blobs
		target.Secrets = &scanner.SecretsOptions{
			MaxFileBytes: pol.Secrets.MaxFileBytes,
			SkipGlobs:    pol.Secrets.SkipGlobs,
		}
		target.MaxFileBytes = map[string]int64{
			"iac":  pol.IaC.MaxFileBytes,
			"deps": pol.Dependencies.MaxFileBytes,
		}
		results := g.Scanners.Run(ctx, target, g.Config.Scan.Workers)
		for _, r := range results {
			g.observeScanner(r)
			if r.Err != nil {
				scanErrs++
				g.Log.Error("scanner failed", "push", req.PushID, "scanner", r.Scanner, "error", r.Err)
			}
		}

		// Accepted findings are removed before the policy sees them, but
		// are still logged and counted, so a growing baseline is visible
		// rather than silent.
		fs := scanner.Findings(results)
		// Counted before the baseline: a waived skip is still a skip, and
		// the metric exists so that skipped content stays visible.
		g.observeSkipped(fs)
		if g.Baselines != nil {
			applied := g.Baselines.For(state.push.Repo).Apply(fs, time.Now())
			if n := len(applied.Suppressed); n > 0 {
				g.Log.Info("findings waived by baseline",
					"push", req.PushID, "repo", state.push.Repo, "count", n)
				suppressed = append(suppressed, applied.Suppressed...)
				g.observeSuppressed(n)
			}
			fs = applied.Reported
		}
		g.observeFindings(fs)
		all = append(all, fs...)

		d := pol.Evaluate(fs, scanErrs)
		reasons = append(reasons, d.Reasons...)
		if strictness(d.Verdict) > strictness(verdict) {
			verdict = d.Verdict
		}

		// Fail closed: a verdict with no audit entry must not take effect,
		// whether it releases, holds or blocks. Returning before
		// setDecision also keeps Receive from forwarding the push.
		if err := g.record(ctx, state, u, d, fs, scanErrs); err != nil {
			return hook.Response{Err: "audit log unavailable; push rejected"}
		}
	}

	decision := policy.Decision{Verdict: verdict, Reasons: reasons}

	// A hold rejects at the git level, and git discards a rejected
	// push's objects. Copy them into the quarantine repo first, while
	// the hook is still blocked and they still exist, or there would be
	// nothing left for a reviewer to approve.
	if verdict == policy.Hold {
		if err := g.preserve(ctx, state.push, git, req); err != nil {
			g.Log.Error("preserve held objects", "push", req.PushID, "error", DisplayError(err))
			return hook.Response{Err: "could not park the push for review"}
		}
	}

	g.setDecision(req.PushID, decision, req.Updates, all)

	if err := g.writeReport(req.PushID, state.push.Repo, all, suppressed, decision); err != nil {
		g.Log.Error("write sarif report", "push", req.PushID, "error", err)
	}

	g.observeScan(time.Since(started), string(verdict))

	return hook.Response{
		Verdict: verdict,
		Message: Render(state.push.Repo, req.PushID, all, decision),
	}
}

// describe computes what a scanner is allowed to see about one ref update.
//
// git is passed through from the hook request because the incoming objects
// are still in git's own receive-pack quarantine at this point; see
// gitutil.Repo.
func (g *Gateway) describe(ctx context.Context, push *quarantine.Push, git gitutil.Repo, u hook.RefUpdate) (*scanner.Target, error) {
	commits, err := gitutil.NewCommits(ctx, git, u.OldRev, u.NewRev)
	if err != nil {
		return nil, err
	}
	files, err := gitutil.ChangedFiles(ctx, git, u.OldRev, u.NewRev)
	if err != nil {
		return nil, err
	}
	blobs, err := gitutil.PushedBlobs(ctx, git, u.OldRev, u.NewRev)
	if err != nil {
		return nil, err
	}
	tags, err := gitutil.PushedTags(ctx, git, u.NewRev)
	if err != nil {
		return nil, err
	}
	return &scanner.Target{
		Repo:     push.Repo,
		Git:      git,
		Ref:      u.Ref,
		OldRev:   u.OldRev,
		NewRev:   u.NewRev,
		Commits:  commits,
		Tags:     tags,
		Files:    files,
		NewBlobs: blobs,
	}, nil
}

func (g *Gateway) record(ctx context.Context, state *inflightPush, u hook.RefUpdate,
	d policy.Decision, fs []finding.Finding, scanErrs int) error {

	if _, err := g.Audit.Append(audit.Entry{
		PushID:        state.push.ID,
		Repo:          state.push.Repo,
		Ref:           DisplayRef(u.Ref),
		OldRev:        u.OldRev,
		NewRev:        u.NewRev,
		Actor:         state.identity.User.Username,
		Verdict:       string(d.Verdict),
		FindingCount:  len(fs),
		ScannerErrors: scanErrs,
		Reasons:       d.Reasons,
	}); err != nil {
		// An unrecordable verdict is a failure of the gateway's whole
		// purpose, so it is logged at error level and the caller rejects
		// the push.
		g.Log.Error("append audit entry", "push", state.push.ID, "error", err)
		return err
	}
	return nil
}

func (g *Gateway) writeReport(pushID, repo string, fs []finding.Finding, suppressed []baseline.Suppressed, d policy.Decision) error {
	if err := os.MkdirAll(g.Config.ReportsDir(), 0o700); err != nil {
		return fmt.Errorf("create reports dir: %w", err)
	}
	path := filepath.Join(g.Config.ReportsDir(), pushID+".sarif.json")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create report: %w", err)
	}
	defer f.Close()

	props := map[string]string{
		"push_id": pushID,
		"repo":    repo,
		"verdict": string(d.Verdict),
		"time":    time.Now().UTC().Format(time.RFC3339),
	}
	if len(suppressed) > 0 {
		props["suppressed_count"] = strconv.Itoa(len(suppressed))
	}

	// Waived findings go into the report too, marked suppressed, so the
	// record shows what the baseline hid rather than quietly dropping it.
	report := sarif.Build(fs, Version, props)
	sarif.AppendSuppressed(&report, toSarifSuppressed(suppressed))
	return sarif.Write(f, report)
}

// release hands a released push to the outbox.
//
// The row is written before the first attempt, so a push git has already
// reported as successful survives a failed or interrupted forward. Delivery
// runs on a context detached from the request: a client that disconnects
// after success must not cancel it. If the row cannot be written the push is
// still attempted, but a failure then leaves the quarantine repo on disk
// rather than deleting the only copy.
func (g *Gateway) release(ctx context.Context, push *quarantine.Push, repo string, state *inflightPush) error {
	if g.upstreamURL(repo) == "" {
		push.Close()
		return fmt.Errorf("push %s not released: repo %q has no upstream configured", push.ID, repo)
	}

	row := store.PendingForward{
		PushID:         push.ID,
		Repo:           repo,
		QuarantinePath: push.Path,
		Actor:          state.identity.User.Username,
		State:          store.ForwardPending,
		CreatedAt:      time.Now(),
	}
	row.NextAttemptAt = row.CreatedAt
	for _, u := range state.updates {
		if u.NewRev == gitutil.ZeroOID {
			// A deletion. The gateway does not propagate ref deletions:
			// there is nothing to scan, and deleting a branch upstream is
			// not something a scanning proxy should do on its own.
			g.Log.Warn("ref deletion not forwarded", "repo", repo, "ref", DisplayRef(u.Ref))
			continue
		}
		row.Refs = append(row.Refs, store.ForwardRef{Ref: u.Ref, OldRev: u.OldRev, NewRev: u.NewRev})
	}
	if len(row.Refs) == 0 {
		push.Close()
		return nil
	}

	tracked := g.Forwards != nil
	if tracked {
		if err := g.Forwards.CreateForward(ctx, row); err != nil {
			g.Log.Error("queue released push; forwarding once without a retry record",
				"push", push.ID, "repo", repo, "error", err)
			tracked = false
		}
	} else {
		g.Log.Warn("no forward store configured; a failed forward will not be retried", "push", push.ID)
	}

	out := g.Outbox().Attempt(context.WithoutCancel(ctx), row, tracked)
	switch out.Result {
	case ResultForwarded:
	case ResultSkipped:
		g.Log.Info("released push queued behind an earlier one", "push", push.ID, "repo", repo, "detail", out.Detail)
	default:
		// The developer already saw success from git; the audit trail and
		// the outbox are how the failure stays visible.
		g.Log.Error("released push has not reached upstream",
			"push", push.ID, "repo", repo, "result", out.Result, "detail", out.Detail)
	}
	return nil
}

func (g *Gateway) upstreamURL(repo string) string {
	if r, ok := g.Config.Repos[repo]; ok {
		return r.URL
	}
	return ""
}

func strictness(v policy.Verdict) int {
	switch v {
	case policy.Block:
		return 2
	case policy.Hold:
		return 1
	default:
		return 0
	}
}

func (g *Gateway) register(push *quarantine.Push, id auth.Identity) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.inflight[push.ID] = &inflightPush{push: push, identity: id}
}

// InFlight reports how many pushes are between the quarantine being created
// and their verdict being taken: the pushes a shutdown would cut off.
func (g *Gateway) InFlight() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.inflight)
}

func (g *Gateway) lookup(pushID string) *inflightPush {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.inflight[pushID]
}

func (g *Gateway) setDecision(pushID string, d policy.Decision, updates []hook.RefUpdate, findings []finding.Finding) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if s, ok := g.inflight[pushID]; ok {
		s.decision = d
		s.decided = true
		s.updates = updates
		s.findings = findings
	}
}

func (g *Gateway) take(pushID string) *inflightPush {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.inflight[pushID]
	delete(g.inflight, pushID)
	return s
}

// recordHold persists a parked push so a reviewer can find it later.
//
// Every ref in the push is recorded, because approval forwards all of
// them, and the findings are stored with it so the reviewer sees what
// the scanners saw without re-running them.
func (g *Gateway) recordHold(ctx context.Context, push *quarantine.Push, repo string, state *inflightPush) error {
	if g.Held == nil {
		return fmt.Errorf("hold verdict reached but no held-push store is configured")
	}

	for i, u := range state.updates {
		// One row per ref. The first keeps the push id so logs and the
		// audit trail line up; the rest are suffixed.
		id := push.ID
		if i > 0 {
			id = fmt.Sprintf("%s-%d", push.ID, i)
		}
		err := g.Held.CreateHeldPush(ctx, store.HeldPush{
			ID:             id,
			Repo:           repo,
			Ref:            u.Ref,
			OldRev:         u.OldRev,
			NewRev:         u.NewRev,
			ActorUserID:    state.identity.User.ID,
			QuarantinePath: push.Path,
			Findings:       state.findings,
			Reasons:        state.decision.Reasons,
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// preserve copies a held push's objects out of git's receive-pack
// quarantine into the gateway's own, and anchors a ref at each new tip
// so a later gc cannot reclaim them.
func (g *Gateway) preserve(ctx context.Context, push *quarantine.Push, git gitutil.Repo, req hook.Request) error {
	if err := gitutil.ImportObjects(ctx, gitutil.At(push.Path), req.ObjectDir); err != nil {
		return err
	}
	for _, dir := range strings.Split(req.AlternateObjectDirs, ":") {
		if dir = strings.TrimSpace(dir); dir != "" {
			if err := gitutil.ImportObjects(ctx, gitutil.At(push.Path), dir); err != nil {
				return err
			}
		}
	}

	for _, u := range req.Updates {
		if u.NewRev == gitutil.ZeroOID {
			continue
		}
		ref := "refs/held/" + push.ID + "/" + strings.TrimPrefix(u.Ref, "refs/")
		if err := gitutil.Anchor(ctx, gitutil.At(push.Path), ref, u.NewRev); err != nil {
			return err
		}
	}
	return nil
}

// toSarifSuppressed converts waived findings for the report.
func toSarifSuppressed(ss []baseline.Suppressed) []sarif.SuppressedFinding {
	out := make([]sarif.SuppressedFinding, len(ss))
	for i, s := range ss {
		out[i] = sarif.SuppressedFinding{Finding: s.Finding, Justification: s.Reason}
	}
	return out
}

func (g *Gateway) observeScan(d time.Duration, verdict string) {
	if g.Metrics == nil {
		return
	}
	g.Metrics.ObserveScan(d)
	g.Metrics.ObserveVerdict(verdict)
}

func (g *Gateway) observeScanner(r scanner.Result) {
	if g.Metrics == nil {
		return
	}
	g.Metrics.ObserveScanner(r.Scanner, r.Duration, r.Err != nil)
}

func (g *Gateway) observeFindings(fs []finding.Finding) {
	if g.Metrics == nil {
		return
	}
	for _, f := range fs {
		g.Metrics.ObserveFinding(f.Scanner, f.Severity.String())
	}
}

func (g *Gateway) observeSkipped(fs []finding.Finding) {
	if g.Metrics == nil {
		return
	}
	for _, f := range fs {
		if scanner, ok := finding.SkipScanner(f.RuleID); ok {
			g.Metrics.ObserveSkipped(scanner, f.Metadata["reason"])
		}
	}
}

func (g *Gateway) observeSuppressed(n int) {
	if g.Metrics != nil {
		g.Metrics.ObserveSuppressed(n)
	}
}
