package dashboard

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"

	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// Machine-readable codes on 400 note errors, so the UI never matches on text.
const (
	codeNoteRequired       = "note_required"
	codeNoteTooLong        = "note_too_long"
	codeNoteContainsSecret = "note_contains_secret"
)

// writeCodedError is writeError plus a "code" field.
func writeCodedError(w http.ResponseWriter, status int, msg, code string) {
	writeJSON(w, status, map[string]string{"error": msg, "code": code})
}

// maxDecisionBody bounds the approve/reject request body.
const maxDecisionBody = 16 << 10

// decisionRequest reads the JSON body of an approve or reject call. It writes
// the error response itself and reports ok=false when the request is unusable.
func decisionRequest(w http.ResponseWriter, r *http.Request) (note string, ok bool) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return "", false
	}
	var body struct {
		Note string `json:"note"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxDecisionBody)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return "", false
		}
		writeError(w, http.StatusBadRequest, "body must be JSON like {\"note\": \"...\"}")
		return "", false
	}
	return body.Note, true
}

// reviewer is who the decision is attributed to, and how it is described in
// the audit trail. Identical to the CLI's, except via says "dashboard".
func reviewer(p Principal) (gateway.ReviewerIdentity, string) {
	return gateway.ReviewerIdentity{ID: p.UserID, Username: p.Username}, "dashboard token " + p.TokenID
}

// approveHold answers POST /api/holds/{id}/approve by calling the same
// gateway.Reviewer.Approve as `gateway review -approve`. The handler decides
// nothing itself: it only maps the Reviewer's answer to a status code.
//
// Success is 202 "queued", never "forwarded": Approve commits the decision and
// the outbox row, and delivery upstream may still be pending or retried.
func (s *Server) approveHold(w http.ResponseWriter, r *http.Request) {
	h, ok := s.lookupHold(w, r)
	if !ok {
		return
	}
	note, ok := decisionRequest(w, r)
	if !ok {
		return
	}
	p, _ := PrincipalFrom(r.Context())
	who, via := reviewer(p)

	_, err := s.data.Reviewer.Approve(r.Context(), h.ID, who, via, note)
	switch {
	case err == nil:
		s.log.Info("dashboard decision", append([]any{"push", h.ID, "user", p.Username, "decision", "approved"}, clientip.From(r).LogAttrs()...)...)
		writeJSON(w, http.StatusAccepted, map[string]string{
			"status": "queued", "message": "approved; queued for forwarding"})
	case errors.Is(err, gateway.ErrAlreadyApproved):
		writeJSON(w, http.StatusOK, map[string]string{
			"status": "already_approved", "message": err.Error()})
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
	default:
		s.decisionError(w, r, h.ID, p, err)
	}
}

// rejectHold answers POST /api/holds/{id}/reject through gateway.Reviewer.Reject.
func (s *Server) rejectHold(w http.ResponseWriter, r *http.Request) {
	h, ok := s.lookupHold(w, r)
	if !ok {
		return
	}
	note, ok := decisionRequest(w, r)
	if !ok {
		return
	}
	p, _ := PrincipalFrom(r.Context())
	who, via := reviewer(p)

	err := s.data.Reviewer.Reject(r.Context(), h.ID, who, via, note)
	switch {
	case err == nil:
		s.log.Info("dashboard decision", append([]any{"push", h.ID, "user", p.Username, "decision", "rejected"}, clientip.From(r).LogAttrs()...)...)
		writeJSON(w, http.StatusOK, map[string]string{
			"status": "rejected", "message": "rejected; nothing was forwarded"})
	case errors.Is(err, store.ErrNotFound):
		// The hold exists (lookupHold found it) but was no longer pending
		// when the claim ran: someone resolved it first. Reject has no
		// ErrHoldConflict of its own, so this is how it reports that.
		writeError(w, http.StatusConflict, "this push has already been resolved")
	default:
		s.decisionError(w, r, h.ID, p, err)
	}
}

// expireHold answers POST /api/holds/{id}/expire through
// gateway.Reviewer.ExpireHold: the reviewer gives up on a pending push without
// approving or rejecting it. Nothing is forwarded.
func (s *Server) expireHold(w http.ResponseWriter, r *http.Request) {
	h, ok := s.lookupHold(w, r)
	if !ok {
		return
	}
	note, ok := decisionRequest(w, r)
	if !ok {
		return
	}
	p, _ := PrincipalFrom(r.Context())
	who, via := reviewer(p)

	err := s.data.Reviewer.ExpireHold(r.Context(), h.ID, who, via, note)
	switch {
	case err == nil:
		s.log.Info("dashboard decision", append([]any{"push", h.ID, "user", p.Username, "decision", "expired"}, clientip.From(r).LogAttrs()...)...)
		writeJSON(w, http.StatusOK, map[string]string{
			"status": "expired", "message": "expired; nothing was forwarded"})
	case errors.Is(err, gateway.ErrAlreadyExpired):
		writeJSON(w, http.StatusOK, map[string]string{
			"status": "already_expired", "message": err.Error()})
	case errors.Is(err, gateway.ErrHoldConflict):
		writeError(w, http.StatusConflict, "this push has already been approved or rejected")
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
	default:
		s.decisionError(w, r, h.ID, p, err)
	}
}

// decisionError maps the failures the two decisions share. The log line names
// the push and the user and carries the error; it never carries the note,
// which a reviewer may have pasted a secret into.
func (s *Server) decisionError(w http.ResponseWriter, r *http.Request, id string, p Principal, err error) {
	switch {
	case errors.Is(err, gateway.ErrNoteRequired):
		writeCodedError(w, http.StatusBadRequest, err.Error(), codeNoteRequired)
	case errors.Is(err, gateway.ErrNoteTooLong):
		writeCodedError(w, http.StatusBadRequest, err.Error(), codeNoteTooLong)
	case errors.Is(err, gateway.ErrNoteContainsSecret):
		// The message is safe to return: the credential error carries only
		// rule ids and the redacted excerpt, never the match.
		writeCodedError(w, http.StatusBadRequest, err.Error(), codeNoteContainsSecret)
	case errors.Is(err, gateway.ErrHoldConflict):
		writeError(w, http.StatusConflict, "this push has already been rejected or expired")
	case errors.Is(err, gateway.ErrResetting):
		// Nothing was audited or changed; the reviewer can simply retry.
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusServiceUnavailable, gateway.ErrResetting.Error())
	case errors.Is(err, gateway.ErrAuditUnavailable):
		s.log.Error("dashboard decision refused: audit log unavailable",
			append([]any{"push", id, "user", p.Username, "error", err}, clientip.From(r).LogAttrs()...)...)
		writeError(w, http.StatusServiceUnavailable, "audit log unavailable; nothing changed")
	default:
		s.log.Error("dashboard decision failed",
			append([]any{"push", id, "user", p.Username, "error", err}, clientip.From(r).LogAttrs()...)...)
		writeError(w, http.StatusInternalServerError, "the decision could not be completed")
	}
}
