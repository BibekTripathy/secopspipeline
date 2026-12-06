package web

import (
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
	"github.com/BibekTripathy/SecOpsPipeline/internal/demo"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// holdRow is one row of the list page.
type holdRow struct {
	ID       string
	Repo     string
	Ref      string
	State    string
	Age      string
	Findings int
	Withheld bool
}

type holdsPage struct {
	base
	Rows []holdRow
}

// findingRow is a finding as the page shows it: only the text the terminal
// prints (gateway.FindingLocation and gateway.FindingSummary), never raw
// content or an unredacted excerpt.
type findingRow struct {
	Severity string
	RuleID   string
	Location string
	Summary  string
}

type holdView struct {
	ID       string
	Repo     string
	Ref      string
	OldRev   string
	NewRev   string
	State    string
	Age      string
	Note     string
	Pending  bool
	Findings []findingRow
}

type holdPage struct {
	base
	Hold    holdView
	CSRF    string
	Message string
}

// notFound is the one 404 for an unknown id and for a hold in a repo that is
// not a demo repo, so the two cannot be told apart.
func notFound(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }

// demoHold loads the hold named in the URL. It writes the 404 itself (also for
// holds outside the demo repos) or a 500, and reports ok=false then.
func (h *Handler) demoHold(w http.ResponseWriter, r *http.Request) (store.HeldPush, bool) {
	hp, err := h.o.DB.HeldPushByID(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, store.ErrNotFound), err == nil && !h.o.Config.IsDemoRepo(hp.Repo):
		notFound(w, r)
		return store.HeldPush{}, false
	case err != nil:
		h.log.Error("demo: load hold", "push", r.PathValue("id"), "error", err)
		h.message(w, http.StatusInternalServerError, "Error", "The hold could not be loaded.", "/demo/holds")
		return store.HeldPush{}, false
	}
	return hp, true
}

func (h *Handler) view(hp store.HeldPush) holdView {
	v := holdView{
		ID: hp.ID, Repo: hp.Repo, Ref: gateway.DisplayRef(hp.Ref),
		OldRev: gateway.ShortRev(hp.OldRev), NewRev: gateway.ShortRev(hp.NewRev),
		State: string(hp.State), Age: gateway.Waited(time.Since(hp.CreatedAt)),
		Note: hp.ResolutionNote, Pending: hp.State == store.HeldPending,
		Findings: make([]findingRow, 0, len(hp.Findings)),
	}
	if v.OldRev == "" || isZeroRev(hp.OldRev) {
		v.OldRev = "(new branch)"
	}
	for _, f := range hp.Findings {
		v.Findings = append(v.Findings, findingRow{
			Severity: f.Severity.String(), RuleID: f.RuleID,
			Location: gateway.FindingLocation(f), Summary: gateway.FindingSummary(f),
		})
	}
	return v
}

func isZeroRev(r string) bool {
	for _, c := range r {
		if c != '0' {
			return false
		}
	}
	return r != ""
}

// holdsList answers GET /demo/holds.
func (h *Handler) holdsList(w http.ResponseWriter, r *http.Request) {
	all, err := h.o.DB.ListHeldPushes(r.Context(), "")
	if err != nil {
		h.log.Error("demo: list holds", "error", err)
		h.message(w, http.StatusInternalServerError, "Error", "The list could not be loaded.", "/")
		return
	}
	rows := make([]store.HeldPush, 0, len(all))
	for _, hp := range all {
		if h.o.Config.IsDemoRepo(hp.Repo) {
			rows = append(rows, hp)
		}
	}
	// Pending first; the store's newest-first order is kept within each group.
	sort.SliceStable(rows, func(i, j int) bool {
		return rows[i].State == store.HeldPending && rows[j].State != store.HeldPending
	})
	if len(rows) > maxListRows {
		rows = rows[:maxListRows]
	}
	page := holdsPage{base: h.base("Held pushes"), Rows: make([]holdRow, 0, len(rows))}
	for _, hp := range rows {
		row := holdRow{
			ID: hp.ID, Repo: hp.Repo, Ref: gateway.DisplayRef(hp.Ref), State: string(hp.State),
			Age: gateway.Waited(time.Since(hp.CreatedAt)), Findings: len(hp.Findings),
		}
		if ids := h.itemRules(row.ID, row.Repo, row.Ref, row.State, row.Age, strconv.Itoa(row.Findings)); len(ids) > 0 {
			// One bad row must not hide the rest. The whole-page guard stays as
			// the backstop for anything this check misses.
			h.log.Error("demo item withheld: it matched a credential rule",
				"route", routeOf(r), "push", hp.ID, "rules", join(ids))
			row = holdRow{ID: hp.ID, Withheld: true}
		}
		page.Rows = append(page.Rows, row)
	}
	h.render(w, r, http.StatusOK, "holds.html", page)
}

// holdShow answers GET /demo/holds/{id}.
func (h *Handler) holdShow(w http.ResponseWriter, r *http.Request) {
	hp, ok := h.demoHold(w, r)
	if !ok {
		return
	}
	h.showHold(w, r, http.StatusOK, hp, "")
}

// showHold renders the hold page with a CSRF token and, optionally, an error
// message above it. A note typed earlier is never put back into the form.
func (h *Handler) showHold(w http.ResponseWriter, r *http.Request, status int, hp store.HeldPush, msg string) {
	field, err := h.formToken(w, r)
	if err != nil {
		h.log.Error("demo: csrf token", "error", err)
		h.message(w, http.StatusInternalServerError, "Error", "The page could not be rendered.", "/demo/holds")
		return
	}
	h.render(w, r, status, "hold.html", holdPage{base: h.base("Held push"), Hold: h.view(hp), CSRF: field, Message: msg})
}

// decide returns the handler of POST /demo/holds/{id}/approve or /reject.
//
// The checks run in this order, each before the next can cost anything: the
// Origin header equals the public origin, the CSRF pair is valid for this
// epoch, the visitor is within the decision rate limit, and only then is the
// hold looked up and the Reviewer called.
func (h *Handler) decide(approve bool) http.HandlerFunc {
	verb := "reject"
	if approve {
		verb = "approve"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		client := clientip.From(r)

		if r.Header.Get("Origin") != h.origin {
			h.message(w, http.StatusForbidden, "Refused", "This request did not come from this site, so it was refused.", "/demo/holds")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		if err := r.ParseForm(); err != nil {
			h.message(w, http.StatusBadRequest, "Bad request", "The form could not be read.", "/demo/holds")
			return
		}
		if !h.csrfOK(r) {
			h.message(w, http.StatusForbidden, "Refused",
				"This form is missing its security token or is out of date (the demo may have been reset). Reload the page and try again.", "/demo/holds")
			return
		}
		if ok, wait := h.limiter.allow(client.LimitKey(), h.now()); !ok {
			secs := int(wait/time.Second) + 1
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			h.message(w, http.StatusTooManyRequests, "Slow down", "Too many decisions from you in the last minute. Try again shortly.", "/demo/holds")
			return
		}

		hp, ok := h.demoHold(w, r)
		if !ok {
			return
		}
		who := gateway.ReviewerIdentity{ID: h.o.VisitorUserID, Username: visitorName(client.Visitor)}
		note := r.PostFormValue("note")

		var err error
		if approve {
			_, err = h.o.Reviewer.Approve(r.Context(), hp.ID, who, viaPublicDemo, note)
		} else {
			err = h.o.Reviewer.Reject(r.Context(), hp.ID, who, viaPublicDemo, note)
		}
		if err == nil {
			h.log.Info("demo decision", append([]any{"push", hp.ID, "decision", verb}, client.LogAttrs()...)...)
			http.Redirect(w, r, "/demo/holds/"+url.PathEscape(hp.ID), http.StatusSeeOther)
			return
		}
		h.decisionError(w, r, hp, verb, err, client)
	}
}

// visitorName is the reviewer's username: the salted visitor hash. It never
// falls back to an address; without a hash all such requests share one name.
func visitorName(v string) string {
	if v == "" {
		return demo.VisitorUsername + ":unknown"
	}
	return v
}

// decisionError maps what the Reviewer said to a status and a page. The note is
// never logged and never echoed; the credential error carries only rule ids and
// the redacted excerpt, which is safe to show.
func (h *Handler) decisionError(w http.ResponseWriter, r *http.Request, hp store.HeldPush, verb string, err error, client clientip.Info) {
	switch {
	case errors.Is(err, gateway.ErrNoteRequired), errors.Is(err, gateway.ErrNoteTooLong), errors.Is(err, gateway.ErrNoteContainsSecret):
		h.showHold(w, r, http.StatusBadRequest, hp, err.Error())
	case errors.Is(err, gateway.ErrHoldConflict), errors.Is(err, gateway.ErrAlreadyApproved), errors.Is(err, gateway.ErrAlreadyExpired):
		h.showHold(w, r, http.StatusConflict, hp, "This push has already been decided, so nothing was changed.")
	case errors.Is(err, gateway.ErrResetting):
		w.Header().Set("Retry-After", "60")
		h.message(w, http.StatusServiceUnavailable, "Resetting", gateway.ErrResetting.Error()+".", "/demo/holds")
	case errors.Is(err, gateway.ErrAuditUnavailable):
		h.log.Error("demo decision refused: audit log unavailable",
			append([]any{"push", hp.ID, "decision", verb, "error", err}, client.LogAttrs()...)...)
		h.message(w, http.StatusServiceUnavailable, "Unavailable", "The audit log is unavailable, so nothing was changed. Try again later.", "/demo/holds")
	case errors.Is(err, store.ErrNotFound):
		// Reject (unlike Approve) answers "not found" for a hold someone else
		// resolved first. If the hold is still there it was decided; if not, a
		// reset wiped it between the lookup and the decision.
		if cur, gerr := h.o.DB.HeldPushByID(r.Context(), hp.ID); gerr == nil {
			h.showHold(w, r, http.StatusConflict, cur, "This push has already been decided, so nothing was changed.")
			return
		}
		notFound(w, r)
	default:
		h.log.Error("demo decision failed",
			append([]any{"push", hp.ID, "decision", verb, "error", gateway.DisplayError(err)}, client.LogAttrs()...)...)
		h.message(w, http.StatusInternalServerError, "Error", "The decision could not be completed.", "/demo/holds")
	}
}
