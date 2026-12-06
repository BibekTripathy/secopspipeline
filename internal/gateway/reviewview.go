package gateway

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// This file is the single definition of how review-related data is turned
// into text for humans. The push terminal output (Render), the
// `gateway review` CLI and any web dashboard must all use these helpers, so
// a finding reads, and is redacted, identically everywhere.

// FindingLocation says where a finding is: "file:line", "file", the
// abbreviated commit id, or "-" when nothing is known.
//
// Findings in push metadata have no file: the scanner attributes them with
// File "ref:<masked name>", "author:<sha>", "committer:<sha>", "tagger:<sha>"
// or "tag:<sha>", and they read as "ref name", "author of commit <short>"
// and so on. The ref's own text is not repeated here; DisplayRef shows it.
func FindingLocation(f finding.Finding) string {
	if loc, ok := metaLocation(f.File); ok {
		return loc
	}
	switch {
	case f.File != "" && f.Line > 0:
		return fmt.Sprintf("%s:%d", f.File, f.Line)
	case f.File != "":
		return f.File
	case f.Commit != "":
		return ShortRev(f.Commit)
	default:
		return "-"
	}
}

func metaLocation(file string) (string, bool) {
	if file == "ref:" || strings.HasPrefix(file, "ref:") {
		return "ref name", true
	}
	for _, m := range []struct{ prefix, label string }{
		{"author:", "author of commit "},
		{"committer:", "committer of commit "},
		{"tagger:", "tagger of tag "},
		{"tag:", "message of tag "},
	} {
		if sha, ok := strings.CutPrefix(file, m.prefix); ok {
			return m.label + ShortRev(sha), true
		}
	}
	return "", false
}

// DisplayRef is a ref name made safe to record or show: the scanner's
// redaction applied to any credential in it. Every output site for a ref (audit
// entries, logs, terminal, CLI, dashboard) goes through it. The raw ref stays in
// the store and the quarantine repo only, since forwarding an approved push
// needs it; never pass this value to git.
func DisplayRef(ref string) string { return secrets.Mask(ref) }

// DisplayAuthor is a commit author or committer name made safe to show.
func DisplayAuthor(name string) string { return secrets.Mask(name) }

// DisplayError is an error's text made safe to log or record: git errors
// quote the ref they were given.
func DisplayError(err error) string {
	if err == nil {
		return ""
	}
	return secrets.Mask(err.Error())
}

// FindingSummary is the human-readable text of a finding: its message,
// followed by " [<redacted excerpt>]" when there is one, followed by what the
// credential's provider said about it, when that is worth saying:
//
//	" (verified live)"           the provider accepted the credential
//	" (provider rejected it)"    the provider definitively rejected it
//	" (verification inconclusive)" the check ran but gave no answer
//
// Nothing is added for a finding with no verification status, nor for an
// unknown status whose reason is "disabled" or "no_provider" (it was never
// checked, so there is nothing to report). The suffix is one of these fixed
// phrases and never carries Metadata text.
//
// This is the only place a finding's text is composed for humans. It uses
// only Message, Redacted, Verification and the verification reason code and
// never raw content, so every surface that goes through it shows findings
// redacted exactly the same way.
func FindingSummary(f finding.Finding) string {
	s := f.Message
	if f.Redacted != "" {
		s += " [" + f.Redacted + "]"
	}
	return s + verificationSuffix(f)
}

func verificationSuffix(f finding.Finding) string {
	switch f.Verification {
	case finding.VerificationVerified:
		return " (verified live)"
	case finding.VerificationUnverified:
		return " (provider rejected it)"
	case finding.VerificationUnknown:
		switch f.Metadata["verification_reason"] {
		case secrets.VerifyDisabled, secrets.VerifyNoProvider:
			return ""
		}
		return " (verification inconclusive)"
	}
	return ""
}

// ShortRev abbreviates a commit id to its first 8 characters.
func ShortRev(rev string) string {
	if len(rev) > 8 {
		return rev[:8]
	}
	return rev
}

// Waited formats how long something has been waiting: "just now", "5m",
// "3h" or "2d" (the largest whole unit, truncated).
func Waited(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

// ReviewerIdentity is the user making a review decision.
type ReviewerIdentity struct {
	ID       string
	Username string
}

// ResolveReviewer looks up the reviewer by username.
//
// A decision with no name attached is worth very little in an audit log,
// so an empty username is an error rather than defaulted.
func ResolveReviewer(ctx context.Context, db *store.DB, username string) (ReviewerIdentity, error) {
	if username == "" {
		return ReviewerIdentity{}, fmt.Errorf("-as <username> is required, so the decision is attributable")
	}
	u, err := db.UserByUsername(ctx, username)
	if errors.Is(err, store.ErrNotFound) {
		return ReviewerIdentity{}, fmt.Errorf("no such user %q", username)
	}
	if err != nil {
		return ReviewerIdentity{}, err
	}
	return ReviewerIdentity{ID: u.ID, Username: u.Username}, nil
}

// ResponseScanner is the credential check every public or reviewer-facing page
// goes through just before it is sent: the push path's own secrets scanner
// with its default rules and no size cap, so the dashboard and the public demo
// agree with the gateway on what a credential looks like and no rule is
// relaxed or duplicated.
type ResponseScanner struct{ *secrets.Scanner }

// NewResponseScanner builds a ResponseScanner.
func NewResponseScanner() *ResponseScanner {
	sc := secrets.New(nil)
	// Zero means "no cap" (see Scanner.ScanContent): a response is bounded by
	// its handler, and a cap would leave everything past it unscanned.
	sc.MaxFileBytes = 0
	return &ResponseScanner{Scanner: sc}
}

// Rules returns the sorted ids of the secrets rules that fire on text. The
// "secrets.skipped" notice is not a detection and is left out.
func (s *ResponseScanner) Rules(text []byte) []string {
	seen := map[string]bool{}
	for _, f := range s.ScanContent(context.Background(), "response", text) {
		if _, skip := finding.SkipScanner(f.RuleID); skip {
			continue
		}
		seen[f.RuleID] = true
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
