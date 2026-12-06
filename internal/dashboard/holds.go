package dashboard

import (
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// holdSummary is one row of GET /api/holds.
type holdSummary struct {
	ID            string  `json:"id"`
	Repo          string  `json:"repo"`
	Ref           string  `json:"ref"`
	Pusher        string  `json:"pusher"`
	CreatedAt     string  `json:"created_at"`
	Age           string  `json:"age"`
	WorstSeverity *string `json:"worst_severity"`
	FindingCount  int     `json:"finding_count"`
	ExpiresAt     *string `json:"expires_at"`
}

// withheldHold replaces a holdSummary whose text matched a credential rule
// (see guard.rulesInValue). It keeps only fields the server generates and no
// pushed or typed text can reach: id is the push id (random hex, with a "-N"
// suffix for later refs of one push) and created_at is the server clock.
// Repo, ref and pusher come from the push and are dropped, and so are age,
// severity, counts and expiry: they are derived but add nothing a reviewer can
// act on, since the row offers no decision.
type withheldHold struct {
	ID            string   `json:"id"`
	CreatedAt     string   `json:"created_at"`
	Withheld      bool     `json:"withheld"`
	WithheldRules []string `json:"withheld_rules"`
}

// findingView is a finding as the dashboard shows it. It is built only from
// gateway.FindingSummary and gateway.FindingLocation, the text the terminal
// prints, and carries no Metadata, raw content or unredacted excerpt.
type findingView struct {
	Severity string `json:"severity"`
	RuleID   string `json:"rule_id"`
	Scanner  string `json:"scanner"`
	Location string `json:"location"`
	Summary  string `json:"summary"`
	// Verification is the provider's verdict on a credential ("verified",
	// "unverified" or "unknown") and VerificationReason the fixed reason
	// code behind it. Both are server-generated enums, never secret text,
	// and are omitted for findings that have no status.
	Verification       string `json:"verification,omitempty"`
	VerificationReason string `json:"verification_reason,omitempty"`
}

// holdDetail is GET /api/holds/{id}.
type holdDetail struct {
	ID               string        `json:"id"`
	Repo             string        `json:"repo"`
	Ref              string        `json:"ref"`
	OldRev           string        `json:"old_rev"`
	NewRev           string        `json:"new_rev"`
	Pusher           string        `json:"pusher"`
	CreatedAt        string        `json:"created_at"`
	Age              string        `json:"age"`
	ExpiresAt        *string       `json:"expires_at"`
	State            string        `json:"state"`
	ResolvedBy       *string       `json:"resolved_by"`
	ResolutionNote   *string       `json:"resolution_note"`
	Commits          []commitView  `json:"commits"`
	CommitsTruncated bool          `json:"commits_truncated"`
	Findings         []findingView `json:"findings"`
	Reasons          []string      `json:"reasons"`
}

func rfc3339(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// expiresAt is when a pending hold will be reclaimed; null when expiry is off
// or the hold is already resolved (nothing left to expire).
func (s *Server) expiresAt(h store.HeldPush) *string {
	if s.data.HoldExpiry <= 0 || h.State != store.HeldPending {
		return nil
	}
	v := rfc3339(h.CreatedAt.Add(s.data.HoldExpiry))
	return &v
}

func findingViews(fs []finding.Finding) []findingView {
	out := make([]findingView, 0, len(fs))
	for _, f := range fs {
		v := findingView{
			Severity: f.Severity.String(),
			RuleID:   f.RuleID,
			Scanner:  f.Scanner,
			Location: gateway.FindingLocation(f),
			Summary:  gateway.FindingSummary(f),
		}
		if f.Verification != finding.VerificationNone {
			v.Verification = string(f.Verification)
			v.VerificationReason = f.Metadata["verification_reason"]
		}
		out = append(out, v)
	}
	return out
}

// listHolds answers GET /api/holds: pending holds the token may see, newest
// first (the store already orders them). Holds for other repos are not listed.
func (s *Server) listHolds(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	held, err := s.data.DB.ListHeldPushes(r.Context(), store.HeldPending)
	if err != nil {
		s.log.Error("dashboard: list holds", "error", err)
		writeError(w, http.StatusInternalServerError, "could not list holds")
		return
	}
	rows := make([]any, 0, len(held))
	for _, h := range held {
		if !p.CanAccess(h.Repo) {
			continue
		}
		row := holdSummary{
			ID: h.ID, Repo: h.Repo, Ref: gateway.DisplayRef(h.Ref), Pusher: h.ActorUsername,
			CreatedAt: rfc3339(h.CreatedAt), Age: gateway.Waited(h.Age()),
			FindingCount: len(h.Findings), ExpiresAt: s.expiresAt(h),
		}
		if sev, ok := finding.Max(h.Findings); ok {
			v := sev.String()
			row.WorstSeverity = &v
		}
		if ids := s.itemGuard().rulesInValue(row); len(ids) > 0 {
			// One bad row must not hide the rest of the list. The whole-response
			// guard stays as the backstop for anything this check misses.
			s.logWithheld(r, "id", h.ID, ids)
			rows = append(rows, withheldHold{
				ID: h.ID, CreatedAt: rfc3339(h.CreatedAt), Withheld: true, WithheldRules: ids,
			})
			continue
		}
		rows = append(rows, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{"holds": rows})
}

// lookupHold loads the hold named in the URL. An unknown id and a repo the
// token may not see are the same answer, so a restricted token cannot probe
// for holds outside its allowlist. It writes the response when it fails.
func (s *Server) lookupHold(w http.ResponseWriter, r *http.Request) (store.HeldPush, bool) {
	p, _ := PrincipalFrom(r.Context())
	h, err := s.data.DB.HeldPushByID(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, store.ErrNotFound), err == nil && !p.CanAccess(h.Repo):
		writeError(w, http.StatusNotFound, "not found")
		return store.HeldPush{}, false
	case err != nil:
		s.log.Error("dashboard: load hold", "push", r.PathValue("id"), "error", err)
		writeError(w, http.StatusInternalServerError, "could not load the hold")
		return store.HeldPush{}, false
	}
	return h, true
}

// showHold answers GET /api/holds/{id}.
func (s *Server) showHold(w http.ResponseWriter, r *http.Request) {
	h, ok := s.lookupHold(w, r)
	if !ok {
		return
	}
	d := holdDetail{
		ID: h.ID, Repo: h.Repo, Ref: gateway.DisplayRef(h.Ref), OldRev: h.OldRev, NewRev: h.NewRev,
		Pusher: h.ActorUsername, CreatedAt: rfc3339(h.CreatedAt), Age: gateway.Waited(h.Age()),
		ExpiresAt: s.expiresAt(h), State: string(h.State),
		Findings: findingViews(h.Findings),
		Reasons:  append([]string{}, h.Reasons...),
	}
	if h.ResolutionNote != "" {
		d.ResolutionNote = &h.ResolutionNote
	}
	if h.ResolvedBy != "" {
		name, err := s.data.DB.UsernameByID(r.Context(), h.ResolvedBy)
		if err == nil {
			d.ResolvedBy = &name
		} else if !errors.Is(err, store.ErrNotFound) {
			s.log.Warn("dashboard: resolve reviewer name", "push", h.ID, "error", err)
		}
	}
	d.Commits, d.CommitsTruncated = s.commitsOf(r.Context(), h)
	writeJSON(w, http.StatusOK, d)
}

// overview answers GET /api/overview. Verdict counts come from the audit log
// (see overview.go), so they survive restarts and include decisions made by
// the review and retry CLIs; held_pending and forward_pending come from the
// store. All are instance-wide. The top-level released, blocked and held are
// the all-time values, kept for older clients.
func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	snap := s.overviewCounter().snapshot(s.now())
	held, err := s.data.DB.ListHeldPushes(r.Context(), store.HeldPending)
	if err != nil {
		s.log.Error("dashboard: overview holds", "error", err)
		writeError(w, http.StatusInternalServerError, "could not read the overview")
		return
	}
	fwd, err := s.data.DB.CountForwards(r.Context(), store.ForwardPending)
	if err != nil {
		s.log.Error("dashboard: overview forwards", "error", err)
		writeError(w, http.StatusInternalServerError, "could not read the overview")
		return
	}
	writeJSON(w, http.StatusOK, overviewResponse{
		Since:          snap.Since,
		Windows:        snap.Windows,
		AuditIntact:    snap.Intact,
		HeldPending:    len(held),
		ForwardPending: fwd,
		Released:       snap.Windows.All.Released,
		Blocked:        snap.Windows.All.Blocked,
		Held:           snap.Windows.All.Held,
	})
}

// overviewResponse is the JSON of GET /api/overview.
type overviewResponse struct {
	Since          *string         `json:"since"`
	Windows        overviewWindows `json:"windows"`
	AuditIntact    bool            `json:"audit_intact"`
	HeldPending    int             `json:"held_pending"`
	ForwardPending int             `json:"forward_pending"`
	Released       int             `json:"released"`
	Blocked        int             `json:"blocked"`
	Held           int             `json:"held"`
}

// quarantineExists says whether the hold's objects are still on disk. Once a
// hold is rejected, or its forward has landed, the repository is reclaimed.
func quarantineExists(h store.HeldPush) bool {
	if strings.TrimSpace(h.QuarantinePath) == "" {
		return false
	}
	st, err := os.Stat(h.QuarantinePath)
	return err == nil && st.IsDir()
}
