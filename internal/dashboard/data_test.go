package dashboard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
	"github.com/BibekTripathy/SecOpsPipeline/internal/upstream"
)

// The credential-shaped strings below are assembled at run time so this file
// does not trip the repository's own secret scan.
var (
	fakeAWSKey   = "AKIA" + "IOSFODNN7EXAMPLE"
	fakeGHToken  = "ghp_" + strings.Repeat("a1B2c3", 6)
	maskedAWSKey = "AKIA************MPLE"
)

const (
	holdRepo  = "acme/api"
	otherRepo = "other/repo"
	gitZero   = "0000000000000000000000000000000000000000"
)

// dataFixture is a dashboard over a real store, audit log and outbox, with a
// local bare repo as the upstream and a quarantine repository holding three
// commits, so approval can really forward and commits can really be listed.
type dataFixture struct {
	*fixture
	dir       string
	upstream  string
	quar      string
	commits   [3]string // oldest first
	auditPath string
	auditLog  *audit.Log
	reviewer  *gateway.Reviewer
	devID     string
	opts      Options // what the Server was built from; restart builds another
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Ada Lovelace", "GIT_AUTHOR_EMAIL=ada@example.com",
		"GIT_COMMITTER_NAME=Ada Lovelace", "GIT_COMMITTER_EMAIL=ada@example.com",
		"GIT_AUTHOR_DATE=2026-01-02T03:04:05+02:00", "GIT_COMMITTER_DATE=2026-01-02T03:04:05+02:00",
		"LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newDataFixture(t *testing.T, expiry time.Duration) *dataFixture {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	d := &dataFixture{dir: t.TempDir()}
	d.upstream = filepath.Join(d.dir, "up.git")
	d.quar = filepath.Join(d.dir, "quarantine.git")
	git(t, d.dir, "init", "--bare", "--quiet", "--initial-branch=main", d.upstream)
	git(t, d.dir, "init", "--bare", "--quiet", d.quar)

	tree := git(t, d.quar, "mktree")
	parent := ""
	subjects := [3]string{"initial import", "oops pasted credential here", "add the feature"}
	for i, subj := range subjects {
		args := []string{"commit-tree", tree, "-m", subj + "\n\nbody text that must never be shown"}
		if parent != "" {
			args = append(args, "-p", parent)
		}
		parent = git(t, d.quar, args...)
		d.commits[i] = parent
	}
	git(t, d.quar, "update-ref", "refs/held/p1/heads/main", d.commits[2])
	d.auditPath = filepath.Join(d.dir, "audit.jsonl")

	d.fixture = newFixtureWith(t, config.DashboardConfig{}, func(o *Options) {
		db := o.Auth.(*store.DB)
		var err error
		if d.auditLog, err = audit.Open(d.auditPath); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.auditLog.Close() })
		cfg := &config.Config{
			Repos: map[string]config.Repo{
				holdRepo:  {URL: d.upstream},
				otherRepo: {URL: d.upstream},
			},
			Upstream: config.UpstreamConfig{ForwardTimeout: time.Minute, ForwardMaxAttempts: 5},
		}
		d.reviewer = &gateway.Reviewer{
			Config: cfg, DB: db, Audit: d.auditLog,
			Outbox: &gateway.Outbox{
				Config: cfg, Store: db, Pusher: &upstream.Pusher{}, Audit: d.auditLog,
				Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			},
		}
		o.Data = Data{DB: db, Reviewer: d.reviewer, AuditPath: d.auditPath, HoldExpiry: expiry}
		d.opts = *o
	})
	dev, err := d.db.CreateUser(context.Background(), auth.User{Username: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	d.devID = dev.ID
	return d
}

// addHold stores a pending hold backed by the fixture's quarantine.
func (d *dataFixture) addHold(id, repo, ref, oldRev, newRev string, age time.Duration, fs ...finding.Finding) store.HeldPush {
	d.t.Helper()
	h := store.HeldPush{
		ID: id, Repo: repo, Ref: ref, OldRev: oldRev, NewRev: newRev,
		ActorUserID: d.devID, QuarantinePath: d.quar, Findings: fs,
		Reasons:   []string{`rule "secrets" -> hold (1 finding(s))`},
		CreatedAt: time.Now().Add(-age),
	}
	if err := d.db.CreateHeldPush(context.Background(), h); err != nil {
		d.t.Fatal(err)
	}
	return h
}

// mainHold is the standard hold p1: a new branch of three commits whose
// second commit's message carries a finding.
func (d *dataFixture) mainHold() store.HeldPush {
	return d.addHold("p1", holdRepo, "refs/heads/main", gitZero, d.commits[2], 2*time.Hour,
		finding.Finding{
			RuleID: "aws-access-key-id", Scanner: "secrets", Severity: finding.SeverityHigh,
			Message: "AWS access key id committed", File: "commit:" + d.commits[1], Commit: d.commits[1],
			Line: 3, Redacted: maskedAWSKey, Metadata: map[string]string{"raw": "METADATA-MARKER"},
		},
		finding.Finding{
			RuleID: "private-key", Scanner: "secrets", Severity: finding.SeverityMedium,
			Message: "Private key material committed", File: "deploy/key.pem", Commit: d.commits[2], Line: 1,
		})
}

// revSession is a logged-in reviewer.
type revSession struct {
	d      *dataFixture
	cookie *http.Cookie
	csrf   string
	id     string
}

func (d *dataFixture) as(username string, repos []string) *revSession {
	secret, id := d.token(username, repos, auth.ScopeReview)
	c, csrf := d.login(secret)
	return &revSession{d: d, cookie: c, csrf: csrf, id: id}
}

func (s *revSession) get(path string) *httptest.ResponseRecorder {
	return s.d.do("GET", path, "", withCookie(s.cookie))
}

func (s *revSession) post(path, body string, opts ...reqOpt) *httptest.ResponseRecorder {
	base := []reqOpt{withCookie(s.cookie), withCSRF(s.csrf), withOrigin("http://" + testHost), jsonCT}
	return s.d.do("POST", path, body, append(base, opts...)...)
}

func decode(t *testing.T, rr *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(rr.Body.Bytes(), v); err != nil {
		t.Fatalf("body is not JSON (%d): %q", rr.Code, rr.Body)
	}
}

func (d *dataFixture) holdState(id string) store.HeldState {
	d.t.Helper()
	h, err := d.db.HeldPushByID(context.Background(), id)
	if err != nil {
		d.t.Fatal(err)
	}
	return h.State
}

func (d *dataFixture) auditEntries() []audit.Entry {
	d.t.Helper()
	var out []audit.Entry
	if _, err := audit.Walk(d.auditPath, func(_ int, e audit.Entry) { out = append(out, e) }); err != nil {
		d.t.Fatal(err)
	}
	return out
}

func (d *dataFixture) pushedUpstream(ref string) bool {
	return exec.Command("git", "-C", d.upstream, "rev-parse", "--verify", "--quiet", ref).Run() == nil
}

func note(s string) string { b, _ := json.Marshal(map[string]string{"note": s}); return string(b) }

func TestDataEndpointsRequireReviewSession(t *testing.T) {
	d := newDataFixture(t, 0)
	d.mainHold()
	rita := d.as("rita", nil)

	for _, path := range []string{"/api/holds", "/api/holds/p1", "/api/audit", "/api/overview"} {
		if rr := d.do("GET", path, ""); rr.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without a session = %d, want 401", path, rr.Code)
		}
		if rr := rita.get(path); rr.Code != http.StatusOK {
			t.Errorf("GET %s with a review session = %d, want 200: %s", path, rr.Code, rr.Body)
		}
	}
	for _, path := range []string{"/api/holds/p1/approve", "/api/holds/p1/reject"} {
		if rr := d.do("POST", path, note("x"), jsonCT, withOrigin("http://"+testHost)); rr.Code != http.StatusUnauthorized {
			t.Errorf("POST %s without a session = %d, want 401", path, rr.Code)
		}
	}
	if d.holdState("p1") != store.HeldPending {
		t.Error("an unauthenticated request changed the hold")
	}
}

func TestListHolds(t *testing.T) {
	d := newDataFixture(t, 48*time.Hour)
	d.mainHold()
	d.addHold("p0", holdRepo, "refs/heads/old", gitZero, d.commits[0], 5*time.Hour) // older, no findings
	d.addHold("p9", holdRepo, "refs/heads/new", gitZero, d.commits[0], time.Minute) // newest
	d.addHold("px", otherRepo, "refs/heads/main", gitZero, d.commits[0], time.Hour)
	// A resolved hold is not pending and must not be listed.
	d.addHold("pr", holdRepo, "refs/heads/done", gitZero, d.commits[0], 3*time.Hour)
	if err := d.db.ResolveHeldPush(context.Background(), "pr", store.HeldRejected, d.devID, "no"); err != nil {
		t.Fatal(err)
	}

	type row struct {
		ID            string
		Repo          string
		Pusher        string
		CreatedAt     string  `json:"created_at"`
		Age           string  `json:"age"`
		WorstSeverity *string `json:"worst_severity"`
		FindingCount  int     `json:"finding_count"`
		ExpiresAt     *string `json:"expires_at"`
	}
	list := func(s *revSession) []row {
		var body struct{ Holds []row }
		decode(t, s.get("/api/holds"), &body)
		return body.Holds
	}

	all := list(d.as("rita", nil))
	var ids []string
	byID := map[string]row{}
	for _, h := range all {
		ids = append(ids, h.ID)
		byID[h.ID] = h
	}
	if got := strings.Join(ids, ","); got != "p9,px,p1,p0" {
		t.Fatalf("unrestricted list = %s, want p9,px,p1,p0 (pending only, newest first)", got)
	}
	p1 := byID["p1"]
	if p1.Pusher != "dev" || p1.Age != "2h" || p1.FindingCount != 2 || p1.WorstSeverity == nil || *p1.WorstSeverity != "high" {
		t.Errorf("p1 row = %+v", p1)
	}
	created, err := time.Parse(time.RFC3339, p1.CreatedAt)
	if err != nil || p1.ExpiresAt == nil {
		t.Fatalf("created_at %q / expires_at %v", p1.CreatedAt, p1.ExpiresAt)
	}
	if exp, _ := time.Parse(time.RFC3339, *p1.ExpiresAt); exp.Sub(created) != 48*time.Hour {
		t.Errorf("expires_at - created_at = %v, want 48h", exp.Sub(created))
	}
	if byID["p0"].WorstSeverity != nil {
		t.Error("a hold with no findings must have worst_severity null")
	}

	// A token limited to acme/* never sees the other repo's hold.
	restricted := list(d.as("ron", []string{"acme/*"}))
	for _, h := range restricted {
		if h.Repo != holdRepo {
			t.Errorf("restricted token was shown %+v", h)
		}
	}
	if len(restricted) != 3 {
		t.Errorf("restricted list has %d holds, want 3", len(restricted))
	}
	if n := len(list(d.as("nobody", []string{"docs/*"}))); n != 0 {
		t.Errorf("token with no matching repos sees %d holds, want 0", n)
	}
}

func TestListHoldsNoExpiryIsNull(t *testing.T) {
	d := newDataFixture(t, 0)
	d.mainHold()
	var body struct {
		Holds []struct {
			ExpiresAt *string `json:"expires_at"`
		}
	}
	decode(t, d.as("rita", nil).get("/api/holds"), &body)
	if len(body.Holds) != 1 || body.Holds[0].ExpiresAt != nil {
		t.Errorf("hold_expiry 0 must give expires_at null, got %+v", body.Holds)
	}
}

func TestHoldDetail(t *testing.T) {
	d := newDataFixture(t, 24*time.Hour)
	d.mainHold()
	rr := d.as("rita", nil).get("/api/holds/p1")
	if rr.Code != http.StatusOK {
		t.Fatalf("detail = %d: %s", rr.Code, rr.Body)
	}
	var h struct {
		ID               string
		State            string
		Pusher           string
		OldRev           string  `json:"old_rev"`
		NewRev           string  `json:"new_rev"`
		ExpiresAt        *string `json:"expires_at"`
		Findings         []struct{ Severity, Location, Summary string }
		Reasons          []string
		Commits          []commitView
		CommitsTruncated bool `json:"commits_truncated"`
	}
	decode(t, rr, &h)
	if h.ID != "p1" || h.State != "pending" || h.Pusher != "dev" || h.OldRev != gitZero || h.NewRev != d.commits[2] || h.ExpiresAt == nil {
		t.Errorf("detail = %+v", h)
	}
	if len(h.Reasons) != 1 || len(h.Findings) != 2 {
		t.Fatalf("reasons=%v findings=%v", h.Reasons, h.Findings)
	}
	// Findings read exactly like the terminal's.
	wantLoc := gateway.FindingLocation(finding.Finding{File: "commit:" + d.commits[1], Line: 3})
	if f := h.Findings[0]; f.Severity != "high" || f.Location != wantLoc ||
		f.Summary != "AWS access key id committed ["+maskedAWSKey+"]" {
		t.Errorf("finding 0 = %+v", f)
	}
	if body := rr.Body.String(); strings.Contains(body, "METADATA-MARKER") || strings.Contains(body, "body text that must never be shown") {
		t.Error("response leaks finding metadata or a commit body")
	}

	// New branch: all three commits, newest first, author name only, UTC date.
	if len(h.Commits) != 3 || h.CommitsTruncated {
		t.Fatalf("commits = %+v truncated=%v", h.Commits, h.CommitsTruncated)
	}
	c := h.Commits[0]
	if c.SHA != d.commits[2] || c.Short != d.commits[2][:8] || c.Author != "Ada Lovelace" ||
		c.Date != "2026-01-02T01:04:05Z" || c.Subject == nil || *c.Subject != "add the feature" || c.SubjectWithheld {
		t.Errorf("commit 0 = %+v", c)
	}
	if strings.Contains(rr.Body.String(), "ada@example.com") {
		t.Error("author email is in the response")
	}
}

// A held push's findings carry the provider's verdict as server-generated
// enum values; findings without a status omit the fields. The response guard
// must let all of it through.
func TestHoldDetailShowsVerification(t *testing.T) {
	d := newDataFixture(t, 24*time.Hour)
	mk := func(rule string, v finding.Verification, reason string) finding.Finding {
		f := finding.Finding{
			RuleID: rule, Scanner: "secrets", Severity: finding.SeverityHigh,
			Message: rule + " committed", File: "a.txt", Line: 1, Redacted: maskedAWSKey, Verification: v,
		}
		if reason != "" {
			f.Metadata = map[string]string{"verification_reason": reason}
		}
		return f
	}
	d.addHold("pv", holdRepo, "refs/heads/main", gitZero, d.commits[2], time.Hour,
		mk("github-token", finding.VerificationVerified, "provider"),
		mk("slack-token", finding.VerificationUnverified, "provider"),
		mk("aws-access-key-id", finding.VerificationUnknown, "error"),
		mk("generic-assigned-secret", finding.VerificationUnknown, "disabled"),
		finding.Finding{RuleID: "dockerfile-root", Scanner: "iac", Severity: finding.SeverityMedium, Message: "runs as root"},
	)
	rr := d.as("rita", nil).get("/api/holds/pv")
	if rr.Code != http.StatusOK {
		t.Fatalf("detail = %d: %s", rr.Code, rr.Body)
	}
	var h struct {
		Findings []struct {
			RuleID             string `json:"rule_id"`
			Summary            string
			Verification       *string `json:"verification"`
			VerificationReason *string `json:"verification_reason"`
		}
	}
	decode(t, rr, &h)
	want := []struct{ rule, ver, reason, suffix string }{
		{"github-token", "verified", "provider", " (verified live)"},
		{"slack-token", "unverified", "provider", " (provider rejected it)"},
		{"aws-access-key-id", "unknown", "error", " (verification inconclusive)"},
		{"generic-assigned-secret", "unknown", "disabled", ""},
		{"dockerfile-root", "", "", ""},
	}
	if len(h.Findings) != len(want) {
		t.Fatalf("findings = %+v", h.Findings)
	}
	for i, w := range want {
		f := h.Findings[i]
		if f.RuleID != w.rule {
			t.Fatalf("finding %d is %s, want %s", i, f.RuleID, w.rule)
		}
		if w.ver == "" {
			if f.Verification != nil || f.VerificationReason != nil {
				t.Errorf("%s: fields present for a finding with no status: %v %v", w.rule, f.Verification, f.VerificationReason)
			}
			continue
		}
		if f.Verification == nil || *f.Verification != w.ver || f.VerificationReason == nil || *f.VerificationReason != w.reason {
			t.Errorf("%s: verification/reason = %v/%v, want %s/%s", w.rule, f.Verification, f.VerificationReason, w.ver, w.reason)
		}
		if !strings.HasSuffix(f.Summary, w.suffix) {
			t.Errorf("%s: summary %q lacks suffix %q", w.rule, f.Summary, w.suffix)
		}
	}
	if strings.Contains(rr.Body.String(), "response withheld") {
		t.Error("guard withheld the response")
	}
}

func TestCommitSubjectWithheldWhenFindingPointsAtMessage(t *testing.T) {
	d := newDataFixture(t, 0)
	d.mainHold()
	rr := d.as("rita", nil).get("/api/holds/p1")
	var h struct{ Commits []commitView }
	decode(t, rr, &h)

	bySHA := map[string]commitView{}
	for _, c := range h.Commits {
		bySHA[c.SHA] = c
	}
	bad := bySHA[d.commits[1]]
	if bad.Subject != nil || !bad.SubjectWithheld {
		t.Errorf("commit with a message finding = %+v, want subject null and withheld", bad)
	}
	if strings.Contains(rr.Body.String(), "oops pasted credential here") {
		t.Error("the withheld subject is in the response")
	}
	// The third commit has a finding in a FILE, not its message: subject shown.
	if c := bySHA[d.commits[2]]; c.Subject == nil || c.SubjectWithheld {
		t.Errorf("commit with only a file finding = %+v, want subject shown", c)
	}
	if c := bySHA[d.commits[0]]; c.Subject == nil || *c.Subject != "initial import" {
		t.Errorf("clean commit = %+v", c)
	}
}

func TestCommitRanges(t *testing.T) {
	d := newDataFixture(t, 0)
	d.addHold("pu", holdRepo, "refs/heads/dev", d.commits[0], d.commits[2], time.Hour)
	d.addHold("pn", holdRepo, "refs/heads/feature", gitZero, d.commits[2], time.Hour)
	rita := d.as("rita", nil)

	shas := func(id string) []string {
		var h struct{ Commits []commitView }
		decode(t, rita.get("/api/holds/"+id), &h)
		var out []string
		for _, c := range h.Commits {
			out = append(out, c.SHA)
		}
		return out
	}
	// An update lists old..new: the two commits after the old tip.
	if got := shas("pu"); len(got) != 2 || got[0] != d.commits[2] || got[1] != d.commits[1] {
		t.Errorf("update commits = %v", got)
	}
	// A new branch lists everything the quarantine had no other ref for. The
	// hold's own anchor under refs/held/ must not hide its commits.
	if got := shas("pn"); len(got) != 3 {
		t.Errorf("new branch commits = %v, want all 3", got)
	}
	// An approved hold whose quarantine was reclaimed has no commits to show.
	if err := os.RemoveAll(d.quar); err != nil {
		t.Fatal(err)
	}
	var h struct{ Commits []commitView }
	rr := rita.get("/api/holds/pu")
	decode(t, rr, &h)
	if rr.Code != http.StatusOK || h.Commits == nil || len(h.Commits) != 0 {
		t.Errorf("gone quarantine: %d commits=%v, want 200 and an empty list", rr.Code, h.Commits)
	}
}

func TestCommitListIsCapped(t *testing.T) {
	d := newDataFixture(t, 0)
	// Build maxCommits+5 commits in one go with fast-import.
	var stream strings.Builder
	n := maxCommits + 5
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&stream, "commit refs/held/big/heads/main\nmark :%d\ncommitter T <t@example.com> %d +0000\ndata 2\nc\n", i, 1700000000+i)
		if i > 1 {
			fmt.Fprintf(&stream, "from :%d\n", i-1)
		}
		stream.WriteString("\n")
	}
	cmd := exec.Command("git", "-C", d.quar, "fast-import", "--quiet")
	cmd.Stdin = strings.NewReader(stream.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fast-import: %v\n%s", err, out)
	}
	tip := git(t, d.quar, "rev-parse", "refs/held/big/heads/main")
	d.addHold("pb", holdRepo, "refs/heads/big", gitZero, tip, time.Hour)

	var h struct {
		Commits   []commitView
		Truncated bool `json:"commits_truncated"`
	}
	decode(t, d.as("rita", nil).get("/api/holds/pb"), &h)
	if len(h.Commits) != maxCommits || !h.Truncated {
		t.Errorf("got %d commits truncated=%v, want %d and truncated=true", len(h.Commits), h.Truncated, maxCommits)
	}
}

func TestHoldsOutsideTheAllowlistAre404(t *testing.T) {
	d := newDataFixture(t, 0)
	d.mainHold()
	ron := d.as("ron", []string{"docs/*"}) // cannot see acme/api

	unknown := ron.get("/api/holds/nope")
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unknown id = %d", unknown.Code)
	}
	cases := map[string]*httptest.ResponseRecorder{
		"detail":  ron.get("/api/holds/p1"),
		"approve": ron.post("/api/holds/p1/approve", note("ok")),
		"reject":  ron.post("/api/holds/p1/reject", note("no")),
	}
	for name, rr := range cases {
		if rr.Code != http.StatusNotFound || rr.Body.String() != unknown.Body.String() {
			t.Errorf("%s of a hidden hold = %d %q, want the same 404 as an unknown id (%q)",
				name, rr.Code, rr.Body, unknown.Body)
		}
	}
	rita := d.as("rita", nil)
	for _, p := range []string{"/api/holds/nope/approve", "/api/holds/nope/reject"} {
		if rr := rita.post(p, note("x")); rr.Code != http.StatusNotFound {
			t.Errorf("POST %s unknown id = %d, want 404", p, rr.Code)
		}
	}
	if d.holdState("p1") != store.HeldPending || d.pushedUpstream("refs/heads/main") {
		t.Error("a hidden hold was decided or forwarded")
	}
}

func TestDecisionsNeedCSRF(t *testing.T) {
	d := newDataFixture(t, 0)
	d.mainHold()
	rita := d.as("rita", nil)
	for _, verb := range []string{"approve", "reject"} {
		rr := d.do("POST", "/api/holds/p1/"+verb, note("ok"), withCookie(rita.cookie), jsonCT, withOrigin("http://"+testHost))
		if rr.Code != http.StatusForbidden {
			t.Errorf("%s without X-CSRF-Token = %d, want 403", verb, rr.Code)
		}
		rr = d.do("POST", "/api/holds/p1/"+verb, note("ok"), withCookie(rita.cookie), withCSRF("wrong"), jsonCT, withOrigin("http://"+testHost))
		if rr.Code != http.StatusForbidden {
			t.Errorf("%s with a wrong token = %d, want 403", verb, rr.Code)
		}
	}
	if d.holdState("p1") != store.HeldPending || len(d.auditEntries()) != 0 {
		t.Error("a request refused for CSRF still changed state")
	}
}

func TestApprove(t *testing.T) {
	d := newDataFixture(t, 0)
	d.mainHold()
	rita := d.as("rita", nil)

	rr := rita.post("/api/holds/p1/approve", note("checked with the owner"))
	if rr.Code != http.StatusAccepted {
		t.Fatalf("approve = %d: %s", rr.Code, rr.Body)
	}
	var res map[string]string
	decode(t, rr, &res)
	if res["status"] != "queued" || res["message"] != "approved; queued for forwarding" {
		t.Errorf("response = %v", res)
	}

	es := d.auditEntries()
	if len(es) != 2 || es[0].Verdict != "approved" || es[1].Verdict != "forwarded" {
		t.Fatalf("audit = %+v, want approved then forwarded", es)
	}
	if es[0].Actor != "rita" || es[0].PushID != "p1" {
		t.Errorf("approved entry = %+v", es[0])
	}
	reasons := strings.Join(es[0].Reasons, "|")
	if !strings.Contains(reasons, "note: checked with the owner") || !strings.Contains(reasons, "via: dashboard token "+rita.id) {
		t.Errorf("reasons = %q", reasons)
	}
	if !d.pushedUpstream("refs/heads/main") {
		t.Error("upstream does not have the ref")
	}
	if d.holdState("p1") != store.HeldApproved {
		t.Error("hold not approved")
	}

	// Detail now reports who resolved it and why.
	var h struct {
		ResolvedBy *string `json:"resolved_by"`
		Note       *string `json:"resolution_note"`
		ExpiresAt  *string `json:"expires_at"`
	}
	decode(t, rita.get("/api/holds/p1"), &h)
	if h.ResolvedBy == nil || *h.ResolvedBy != "rita" || h.Note == nil || *h.Note != "checked with the owner" || h.ExpiresAt != nil {
		t.Errorf("resolved detail = %+v", h)
	}

	// Approving again is a harmless no-op.
	rr = rita.post("/api/holds/p1/approve", note("again"))
	decode(t, rr, &res)
	if rr.Code != http.StatusOK || res["status"] != "already_approved" || res["message"] == "" {
		t.Errorf("second approve = %d %v", rr.Code, res)
	}
	if n := len(d.auditEntries()); n != 2 {
		t.Errorf("second approve wrote audit entries: %d total", n)
	}
}

func TestDecisionsRequireANote(t *testing.T) {
	d := newDataFixture(t, 0)
	d.mainHold()
	rita := d.as("rita", nil)
	for _, body := range []string{`{}`, note(""), note("   \n")} {
		rr := rita.post("/api/holds/p1/approve", body)
		if rr.Code != http.StatusBadRequest || !strings.Contains(errorOf(t, rr), "a note is required") {
			t.Errorf("approve %s = %d %s, want 400 with the reviewer's message", body, rr.Code, rr.Body)
		}
	}
	if rr := rita.post("/api/holds/p1/reject", note("")); rr.Code != http.StatusBadRequest {
		t.Errorf("reject with empty note = %d, want 400", rr.Code)
	}
	if d.holdState("p1") != store.HeldPending || len(d.auditEntries()) != 0 {
		t.Error("an empty note changed state")
	}
}

func TestDecisionRequestValidation(t *testing.T) {
	d := newDataFixture(t, 0)
	d.mainHold()
	rita := d.as("rita", nil)
	plain := func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }
	if rr := rita.post("/api/holds/p1/approve", note("x"), plain); rr.Code != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain = %d, want 415", rr.Code)
	}
	if rr := rita.post("/api/holds/p1/approve", "not json"); rr.Code != http.StatusBadRequest {
		t.Errorf("garbage = %d, want 400", rr.Code)
	}
	if rr := rita.post("/api/holds/p1/approve", note(strings.Repeat("a", maxDecisionBody))); rr.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized = %d, want 413", rr.Code)
	}
	if d.holdState("p1") != store.HeldPending {
		t.Error("a malformed request changed state")
	}
}

func TestReject(t *testing.T) {
	d := newDataFixture(t, 0)
	d.mainHold()
	rita := d.as("rita", nil)

	rr := rita.post("/api/holds/p1/reject", note("not ours"))
	var res map[string]string
	decode(t, rr, &res)
	if rr.Code != http.StatusOK || res["status"] != "rejected" {
		t.Fatalf("reject = %d %s", rr.Code, rr.Body)
	}
	es := d.auditEntries()
	if len(es) != 1 || es[0].Verdict != "rejected" || es[0].Actor != "rita" ||
		!strings.Contains(strings.Join(es[0].Reasons, "|"), "via: dashboard token "+rita.id) {
		t.Errorf("audit = %+v", es)
	}
	if d.pushedUpstream("refs/heads/main") {
		t.Error("a rejected push reached upstream")
	}
	// Resolved holds cannot be decided again, either way.
	for _, verb := range []string{"approve", "reject"} {
		if rr := rita.post("/api/holds/p1/"+verb, note("x")); rr.Code != http.StatusConflict {
			t.Errorf("%s after reject = %d, want 409: %s", verb, rr.Code, rr.Body)
		}
	}
}

func TestRejectAnApprovedHoldIs409(t *testing.T) {
	d := newDataFixture(t, 0)
	d.mainHold()
	rita := d.as("rita", nil)
	if rr := rita.post("/api/holds/p1/approve", note("ok")); rr.Code != http.StatusAccepted {
		t.Fatalf("approve = %d", rr.Code)
	}
	if rr := rita.post("/api/holds/p1/reject", note("changed my mind")); rr.Code != http.StatusConflict {
		t.Errorf("reject approved = %d, want 409: %s", rr.Code, rr.Body)
	}
	if d.holdState("p1") != store.HeldApproved {
		t.Error("the approved hold changed state")
	}
}

func TestDecisionFailsClosedWhenAuditIsUnavailable(t *testing.T) {
	for _, verb := range []string{"approve", "reject"} {
		t.Run(verb, func(t *testing.T) {
			d := newDataFixture(t, 0)
			d.mainHold()
			rita := d.as("rita", nil)
			if err := d.auditLog.Close(); err != nil {
				t.Fatal(err)
			}
			rr := rita.post("/api/holds/p1/"+verb, note("ok"))
			if rr.Code != http.StatusServiceUnavailable || errorOf(t, rr) != "audit log unavailable; nothing changed" {
				t.Errorf("%s with a dead audit log = %d %s, want 503", verb, rr.Code, rr.Body)
			}
			if d.holdState("p1") != store.HeldPending {
				t.Error("the hold must stay pending")
			}
			if d.pushedUpstream("refs/heads/main") {
				t.Error("nothing may be forwarded")
			}
			if _, err := os.Stat(d.quar); err != nil {
				t.Errorf("quarantine removed: %v", err)
			}
		})
	}
}

func TestUnexpectedDecisionErrorIs500AndNeverLogsTheNote(t *testing.T) {
	d := newDataFixture(t, 0)
	d.addHold("pu", "unmapped/repo", "refs/heads/main", gitZero, d.commits[0], time.Hour)
	rita := d.as("rita", nil)

	const marker = "NOTE-MARKER-5f2a"
	rr := rita.post("/api/holds/pu/approve", note(marker+" token=hunter2hunter2hunter2"))
	if rr.Code != http.StatusInternalServerError || errorOf(t, rr) != "the decision could not be completed" {
		t.Fatalf("approve with no upstream configured = %d %s, want a generic 500", rr.Code, rr.Body)
	}
	logs := d.logs.String()
	if !strings.Contains(logs, "push=pu") || !strings.Contains(logs, "user=rita") {
		t.Errorf("the failure log should name the push and user:\n%s", logs)
	}

	// Success, conflict and audit-failure paths too: the note is never logged.
	d.mainHold()
	rita.post("/api/holds/p1/approve", note(marker))
	rita.post("/api/holds/p1/reject", note(marker))
	d.addHold("pz", holdRepo, "refs/heads/z", gitZero, d.commits[0], time.Hour)
	d.auditLog.Close()
	rita.post("/api/holds/pz/reject", note(marker))
	if strings.Contains(d.logs.String(), marker) || strings.Contains(d.logs.String(), "hunter2") {
		t.Errorf("a note reached the dashboard log:\n%s", d.logs)
	}
}

func appendAudit(t *testing.T, l *audit.Log, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		sum := sha256.Sum256([]byte(fmt.Sprint("push", i)))
		if _, err := l.Append(audit.Entry{
			PushID: fmt.Sprintf("%x-%x-%x", sum[:4], sum[4:6], sum[6:8]), Repo: holdRepo, Ref: "refs/heads/main",
			OldRev: hex.EncodeToString(sum[:20]), NewRev: hex.EncodeToString(sum[8:28]),
			Actor: "dev", Verdict: "release", FindingCount: i % 3, Reasons: []string{"default: release"},
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAuditPagination(t *testing.T) {
	d := newDataFixture(t, 0)
	appendAudit(t, d.auditLog, 120)
	rita := d.as("rita", nil)

	type page struct {
		Verification struct {
			OK      bool
			Entries int
			Error   *string
		}
		Total, Page int
		PerPage     int `json:"per_page"`
		Entries     []struct {
			Hash    string
			Verdict string
			Reasons []string
		}
	}
	get := func(q string) (page, int) {
		rr := rita.get("/api/audit" + q)
		var p page
		if rr.Code == http.StatusOK {
			decode(t, rr, &p)
		}
		return p, rr.Code
	}

	p, code := get("")
	if code != 200 || p.Total != 120 || p.Page != 1 || p.PerPage != 50 || len(p.Entries) != 50 {
		t.Fatalf("default page = %+v (%d)", p, code)
	}
	if !p.Verification.OK || p.Verification.Entries != 120 || p.Verification.Error != nil {
		t.Errorf("verification = %+v", p.Verification)
	}
	all := d.auditEntries()
	if p.Entries[0].Hash != all[119].Hash || p.Entries[49].Hash != all[70].Hash {
		t.Error("page 1 is not entries 120..71 (newest first)")
	}
	p3, _ := get("?page=3&per_page=50")
	if len(p3.Entries) != 20 || p3.Entries[19].Hash != all[0].Hash {
		t.Errorf("last page has %d entries, want the 20 oldest", len(p3.Entries))
	}
	if p4, _ := get("?page=4"); len(p4.Entries) != 0 || p4.Total != 120 || p4.Entries == nil {
		t.Errorf("past the end = %+v, want an empty (non-null) page", p4)
	}
	if big, _ := get("?per_page=5000"); big.PerPage != maxPerPage || len(big.Entries) != 120 {
		t.Errorf("per_page=5000 gave per_page=%d, %d entries; want it capped to %d", big.PerPage, len(big.Entries), maxPerPage)
	}
	if first := p.Entries[0]; first.Reasons == nil || first.Verdict != "release" {
		t.Errorf("entry = %+v", first)
	}
	for _, q := range []string{"?page=0", "?page=x", "?per_page=0", "?per_page=-1", "?per_page=abc", "?page=1.5"} {
		if _, code := get(q); code != http.StatusBadRequest {
			t.Errorf("GET /api/audit%s = %d, want 400", q, code)
		}
	}
}

func TestAuditIsCachedAndDetectsTampering(t *testing.T) {
	d := newDataFixture(t, 0)
	appendAudit(t, d.auditLog, 5)
	rita := d.as("rita", nil)
	var v struct {
		Verification struct {
			OK      bool
			Entries int
			Error   *string
		}
		Total int
	}

	for i := 0; i < 3; i++ {
		decode(t, rita.get("/api/audit"), &v)
	}
	if !v.Verification.OK || d.srv.audit.walks != 1 {
		t.Errorf("ok=%v after %d walks; the unchanged log must be verified once", v.Verification.OK, d.srv.audit.walks)
	}

	// An append changes size+mtime, so the next request re-verifies.
	appendAudit(t, d.auditLog, 1)
	decode(t, rita.get("/api/audit"), &v)
	if d.srv.audit.walks != 2 || v.Verification.Entries != 6 {
		t.Errorf("walks=%d entries=%d after an append", d.srv.audit.walks, v.Verification.Entries)
	}

	// Rewrite history: change a verdict in the third entry (different length,
	// so the cache key changes too).
	b, err := os.ReadFile(d.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	lines[2] = strings.Replace(lines[2], `"release"`, `"block"`, 1)
	if err := os.WriteFile(d.auditPath, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	decode(t, rita.get("/api/audit"), &v)
	if v.Verification.OK || v.Verification.Error == nil || !strings.Contains(*v.Verification.Error, "entry 3") {
		t.Errorf("tampered log verification = %+v, want ok=false naming entry 3", v.Verification)
	}
	if v.Verification.Entries != 2 || v.Total != 2 {
		t.Errorf("only the 2 valid entries should be listed, got entries=%d total=%d", v.Verification.Entries, v.Total)
	}
}

func TestReadingNeverWritesTheAuditLog(t *testing.T) {
	d := newDataFixture(t, 0)
	appendAudit(t, d.auditLog, 3)
	before, _ := os.ReadFile(d.auditPath)
	rita := d.as("rita", nil)
	for _, p := range []string{"/api/audit", "/api/holds", "/api/overview"} {
		rita.get(p)
	}
	after, _ := os.ReadFile(d.auditPath)
	if string(before) != string(after) {
		t.Error("reading the dashboard changed the audit log")
	}
}

func TestAuditHidesOtherRepos(t *testing.T) {
	d := newDataFixture(t, 0)
	appendAudit(t, d.auditLog, 2)
	if _, err := d.auditLog.Append(audit.Entry{PushID: "x1", Repo: otherRepo, Ref: "refs/heads/main", Actor: "dev", Verdict: "block"}); err != nil {
		t.Fatal(err)
	}
	var v struct {
		Verification struct{ Entries int }
		Total        int
	}
	decode(t, d.as("ron", []string{"acme/*"}).get("/api/audit"), &v)
	if v.Total != 2 || v.Verification.Entries != 3 {
		t.Errorf("restricted audit total=%d verified=%d, want 2 visible of 3 verified", v.Total, v.Verification.Entries)
	}
}

type failingPusher struct{}

func (failingPusher) Push(context.Context, string, string, string, string) error {
	return fmt.Errorf("upstream down")
}

// seedAudit appends entries at explicit times through the fixture's log.
func (d *dataFixture) seedAudit(es ...audit.Entry) {
	d.t.Helper()
	for _, e := range es {
		if _, err := d.auditLog.Append(e); err != nil {
			d.t.Fatal(err)
		}
	}
}

func aEntry(push, verdict string, at time.Time) audit.Entry {
	return audit.Entry{Time: at.UTC(), PushID: push, Repo: holdRepo, Ref: "main", Actor: "dev", Verdict: verdict}
}

func TestOverview(t *testing.T) {
	d := newDataFixture(t, 0)
	now := d.now()
	ago := func(dur time.Duration) time.Time { return now.Add(-dur) }
	// The counts come from the audit log. The first entry (10 days old) is the
	// log's start. Pushes have several ref entries, interleaved.
	d.seedAudit(
		aEntry("pF", "release", ago(240*time.Hour)), // all-time only
		aEntry("pA", "release", ago(2*time.Hour)),   // pA: release, hold, release -> held
		aEntry("pB", "release", ago(2*time.Hour)),   // pB: release
		aEntry("pA", "hold", ago(2*time.Hour)),
		aEntry("pA", "release", ago(2*time.Hour)),
		aEntry("pC", "block", ago(3*time.Hour)), // pC: block, hold -> blocked
		aEntry("pC", "hold", ago(3*time.Hour)),
		aEntry("pD", "release", ago(time.Hour)),
		aEntry("pE", "hold", ago(30*time.Hour)),   // 7d and all-time
		aEntry("pD", "forwarded", ago(time.Hour)), // not a verdict: never counted
		aEntry("pr", "rejected", ago(5*time.Hour)),
		aEntry("pe", "expired", ago(26*time.Hour)),
	)
	d.mainHold()
	d.addHold("p2", holdRepo, "refs/heads/two", gitZero, d.commits[0], time.Hour)
	rita := d.as("rita", nil)
	// One approval that cannot be delivered yet stays in the outbox. It is also
	// an audit entry ("approved"), counted from the log like any other.
	d.reviewer.Outbox.Pusher = failingPusher{}
	if rr := rita.post("/api/holds/p2/approve", note("ok")); rr.Code != http.StatusAccepted {
		t.Fatalf("approve = %d: %s", rr.Code, rr.Body)
	}

	rr := rita.get("/api/overview")
	var o overviewResponse
	decode(t, rr, &o)
	want := overviewResponse{
		Windows: overviewWindows{
			H24: counts{Released: 2, Blocked: 1, Held: 1, Approved: 1, Rejected: 1},
			D7:  counts{Released: 2, Blocked: 1, Held: 2, Approved: 1, Rejected: 1, Expired: 1},
			All: counts{Released: 3, Blocked: 1, Held: 2, Approved: 1, Rejected: 1, Expired: 1},
		},
		AuditIntact:    true,
		HeldPending:    1, // p1; p2 was approved
		ForwardPending: 1,
		Released:       3, Blocked: 1, Held: 2, // legacy keys: all-time
	}
	if o.Since == nil || *o.Since != rfc3339(ago(240*time.Hour)) {
		t.Errorf("since = %v, want %s", o.Since, rfc3339(ago(240*time.Hour)))
	}
	o.Since = nil
	if o != want {
		t.Errorf("overview = %+v\nwant       %+v", o, want)
	}
	// The legacy keys are still top-level numbers, and the new ones are present.
	var raw map[string]json.RawMessage
	decode(t, rr, &raw)
	for _, k := range []string{"since", "windows", "audit_intact", "held_pending", "forward_pending", "released", "blocked", "held"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("response has no %q key: %s", k, rr.Body)
		}
	}
}

// An empty log has no start and no counts; since is null.
func TestOverviewEmptyLog(t *testing.T) {
	d := newDataFixture(t, 0)
	rita := d.as("rita", nil)
	rr := rita.get("/api/overview")
	var raw map[string]json.RawMessage
	decode(t, rr, &raw)
	if string(raw["since"]) != "null" || string(raw["audit_intact"]) != "true" {
		t.Errorf("empty log: since=%s audit_intact=%s, want null and true", raw["since"], raw["audit_intact"])
	}
	var o overviewResponse
	decode(t, rr, &o)
	if o.Windows != (overviewWindows{}) || o.Released != 0 || o.Blocked != 0 || o.Held != 0 {
		t.Errorf("empty log counts = %+v", o)
	}
}

// restart builds a second Server over the same store, log and clock, as a
// restarted gateway would, and routes the fixture's requests to it.
func (d *dataFixture) restart() {
	d.t.Helper()
	srv, err := New(d.opts)
	if err != nil {
		d.t.Fatal(err)
	}
	d.srv = srv
}

func TestOverviewSameAfterRestart(t *testing.T) {
	d := newDataFixture(t, 0)
	now := d.now()
	d.seedAudit(
		aEntry("a", "release", now.Add(-time.Hour)),
		aEntry("b", "hold", now.Add(-2*time.Hour)),
		aEntry("b", "block", now.Add(-2*time.Hour)),
		aEntry("c", "release", now.Add(-200*time.Hour)),
		aEntry("b", "rejected", now.Add(-time.Hour)),
	)
	rita := d.as("rita", nil)
	first := rita.get("/api/overview").Body.String()
	// More entries while the first server is up, then served again.
	d.seedAudit(aEntry("d", "hold", now.Add(-time.Minute)), aEntry("d", "approved", now))
	second := rita.get("/api/overview").Body.String()
	if first == second {
		t.Fatal("the new entries were not counted")
	}

	d.restart()
	third := d.as("rita2", nil).get("/api/overview").Body.String()
	if third != second {
		t.Errorf("overview differs after a restart:\nbefore %s\nafter  %s", second, third)
	}
}

func TestOverviewCountsEntriesFromAnotherProcess(t *testing.T) {
	d := newDataFixture(t, 0)
	now := d.now()
	d.seedAudit(aEntry("a", "release", now))
	rita := d.as("rita", nil)
	var o overviewResponse
	decode(t, rita.get("/api/overview"), &o)
	if o.Windows.All.Released != 1 || o.Windows.All.Approved != 0 {
		t.Fatalf("before = %+v", o.Windows.All)
	}

	// `gateway review` / `gateway retry` run as separate processes with their
	// own handle on the same file.
	other, err := audit.Open(d.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	for _, e := range []audit.Entry{aEntry("h", "hold", now), aEntry("h", "approved", now)} {
		if _, err := other.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	decode(t, rita.get("/api/overview"), &o)
	if o.Windows.All != (counts{Released: 1, Held: 1, Approved: 1}) || !o.AuditIntact {
		t.Errorf("after = %+v intact=%v", o.Windows.All, o.AuditIntact)
	}
}

// tamper rewrites one field of the n-th (1-based) line of the audit file
// without fixing the hash.
func tamper(t *testing.T, path string, n int) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	if !strings.Contains(lines[n-1], `"actor":"dev"`) {
		t.Fatalf("line %d has no actor to change: %s", n, lines[n-1])
	}
	lines[n-1] = strings.Replace(lines[n-1], `"actor":"dev"`, `"actor":"eve"`, 1)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestOverviewBrokenLogCountsVerifiedPrefix(t *testing.T) {
	const marker = "overview audit log not intact"

	t.Run("broken before the server starts", func(t *testing.T) {
		d := newDataFixture(t, 0)
		now := d.now()
		d.seedAudit(
			aEntry("a", "release", now), aEntry("b", "block", now),
			aEntry("c", "hold", now), aEntry("d", "release", now),
		)
		tamper(t, d.auditPath, 3)
		d.restart()
		rita := d.as("rita", nil)
		for i := 0; i < 3; i++ {
			var o overviewResponse
			decode(t, rita.get("/api/overview"), &o)
			// Entries 1 and 2 verify; 3 and 4 are not counted.
			if o.AuditIntact || o.Windows.All != (counts{Released: 1, Blocked: 1}) || o.Held != 0 {
				t.Fatalf("request %d: intact=%v all=%+v held=%d", i, o.AuditIntact, o.Windows.All, o.Held)
			}
		}
		if n := strings.Count(d.logs.String(), marker); n != 1 {
			t.Errorf("error logged %d times, want once:\n%s", n, d.logs)
		}
	})

	t.Run("broken while the server runs", func(t *testing.T) {
		d := newDataFixture(t, 0)
		now := d.now()
		d.seedAudit(aEntry("a", "release", now), aEntry("b", "hold", now))
		rita := d.as("rita", nil)
		var o overviewResponse
		decode(t, rita.get("/api/overview"), &o)
		if !o.AuditIntact || o.Windows.All != (counts{Released: 1, Held: 1}) {
			t.Fatalf("before tampering: intact=%v all=%+v", o.AuditIntact, o.Windows.All)
		}
		tamper(t, d.auditPath, 2) // the last entry the server consumed
		d.logs.Reset()
		for i := 0; i < 3; i++ {
			decode(t, rita.get("/api/overview"), &o)
			// Counted entries stay counted; the break is reported.
			if o.AuditIntact || o.Windows.All != (counts{Released: 1, Held: 1}) {
				t.Fatalf("request %d: intact=%v all=%+v", i, o.AuditIntact, o.Windows.All)
			}
		}
		if n := strings.Count(d.logs.String(), marker); n != 1 {
			t.Errorf("error logged %d times, want once:\n%s", n, d.logs)
		}
	})

	t.Run("missing file is reported and recovers", func(t *testing.T) {
		d := newDataFixture(t, 0)
		d.seedAudit(aEntry("a", "release", d.now()))
		rita := d.as("rita", nil)
		var o overviewResponse
		decode(t, rita.get("/api/overview"), &o)
		if err := os.Rename(d.auditPath, d.auditPath+".away"); err != nil {
			t.Fatal(err)
		}
		decode(t, rita.get("/api/overview"), &o)
		if o.AuditIntact || o.Windows.All.Released != 1 {
			t.Errorf("missing log: intact=%v all=%+v", o.AuditIntact, o.Windows.All)
		}
		if err := os.Rename(d.auditPath+".away", d.auditPath); err != nil {
			t.Fatal(err)
		}
		decode(t, rita.get("/api/overview"), &o)
		if !o.AuditIntact || o.Windows.All.Released != 1 {
			t.Errorf("restored log: intact=%v all=%+v", o.AuditIntact, o.Windows.All)
		}
	})
}

// --- redaction guard ---

func TestGuardWithholdsCredentials(t *testing.T) {
	d := newDataFixture(t, 0)
	leak := func(secret string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{"holds": []map[string]string{{"summary": "found " + secret}}})
		})
	}
	d.srv.router.handle("GET", "/api/test/aws", d.srv.protect(leak(fakeAWSKey)))
	d.srv.router.handle("GET", "/api/test/gh", d.srv.protect(leak(fakeGHToken)))
	d.srv.router.handle("GET", "/api/test/err", d.srv.protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusBadRequest, "bad "+fakeAWSKey) // error bodies are guarded too
	})))
	d.srv.router.handle("GET", "/api/test/escaped", d.srv.protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// JSON escaping turns the quotes into \" in the encoded body.
		writeJSON(w, http.StatusOK, map[string]string{"note": `password="Zx9Qw8Er7Ty6Ui5"`})
	})))
	rita := d.as("rita", nil)

	for path, rule := range map[string]string{
		"/api/test/aws": "aws-access-key-id", "/api/test/gh": "github-token",
		"/api/test/err": "aws-access-key-id", "/api/test/escaped": "generic-assigned-secret",
	} {
		d.logs.Reset()
		rr := rita.get(path)
		if rr.Code != http.StatusInternalServerError || errorOf(t, rr) != "response withheld: it would have contained a credential" {
			t.Errorf("%s = %d %s, want the 500 withheld error", path, rr.Code, rr.Body)
		}
		for _, secret := range []string{fakeAWSKey, fakeGHToken, "Zx9Qw8Er7Ty6Ui5"} {
			if strings.Contains(rr.Body.String(), secret) || strings.Contains(d.logs.String(), secret) {
				t.Errorf("%s: a credential reached the response or the log", path)
			}
		}
		if !strings.Contains(d.logs.String(), rule) || !strings.Contains(d.logs.String(), "GET /api/test/") {
			t.Errorf("%s: log should name rule %s and the route:\n%s", path, rule, d.logs)
		}
	}
}

// A secret a reviewer pasted into a note is withheld wherever it would be
// echoed, and never reaches the page.
func TestGuardCoversStoredNotes(t *testing.T) {
	d := newDataFixture(t, 0)
	d.mainHold()
	rita := d.as("rita", nil)
	// Setup bypasses Reviewer on purpose: it now refuses such notes, but legacy notes were recorded before notes were scanned.
	legacy := "rotated " + fakeAWSKey
	if err := d.db.ResolveHeldPush(context.Background(), "p1", store.HeldRejected, d.devID, legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := d.auditLog.Append(audit.Entry{
		PushID: "p1", Repo: holdRepo, Ref: "refs/heads/main", NewRev: d.commits[2], Actor: "rita",
		Verdict: "rejected", Reasons: []string{"review: rejected", "note: " + legacy, "via: dashboard token " + rita.id},
	}); err != nil {
		t.Fatal(err)
	}
	if rr := rita.get("/api/holds/p1"); rr.Code != http.StatusInternalServerError || strings.Contains(rr.Body.String(), fakeAWSKey) {
		t.Errorf("GET /api/holds/p1 = %d %s; want it withheld", rr.Code, rr.Body)
	}
	// User decision (per-item withholding): an audit page holding such an
	// entry is no longer a whole-response 500. It is 200 with only that entry
	// replaced by a marker naming the rule; the hold detail above stays 500.
	rr := rita.get("/api/audit")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/audit = %d %s; want 200 with a marker", rr.Code, rr.Body)
	}
	var page struct {
		Entries []map[string]any `json:"entries"`
	}
	decode(t, rr, &page)
	if len(page.Entries) != 1 || page.Entries[0]["withheld"] != true ||
		len(page.Entries[0]["withheld_rules"].([]any)) != 1 || page.Entries[0]["withheld_rules"].([]any)[0] != "aws-access-key-id" {
		t.Errorf("audit entries = %v; want one marker naming aws-access-key-id", page.Entries)
	}
	if strings.Contains(rr.Body.String(), fakeAWSKey) {
		t.Error("the credential is in the audit response")
	}
	if strings.Contains(d.logs.String(), fakeAWSKey) {
		t.Error("the credential was logged")
	}
}

// Realistic, legitimate payloads must not trip any rule. If one did, the fix
// would be to report the rule, not to weaken it.
func TestGuardAllowsLegitimateResponses(t *testing.T) {
	d := newDataFixture(t, 0)
	appendAudit(t, d.auditLog, 200) // 64-hex hashes, 40-hex SHAs, UUID-ish push ids
	d.mainHold()
	uuid := "3f2b8c1e-9a4d-4e6f-8b7a-0c1d2e3f4a5b"
	d.addHold(uuid, holdRepo, "refs/heads/uuid", gitZero, d.commits[0], time.Hour,
		finding.Finding{RuleID: "aws-access-key-id", Scanner: "secrets", Severity: finding.SeverityHigh,
			Message: "AWS access key id committed", File: "config/prod.env", Line: 12, Redacted: maskedAWSKey},
		finding.Finding{RuleID: "generic-assigned-secret", Scanner: "secrets", Severity: finding.SeverityHigh,
			Message: "Credential-looking value assigned to a secret-named variable", File: "app.py", Line: 3,
			Redacted: "hunt********ter2"},
		finding.Finding{RuleID: "gateway-token", Scanner: "secrets", Severity: finding.SeverityHigh,
			Message: "Commit Quarantine Gateway access token", File: "x.txt", Line: 1,
			Redacted: "sqg_" + strings.Repeat("*", 35) + "2Xyz"})
	rita := d.as("rita", nil)

	for _, p := range []string{
		"/api/audit?per_page=200", "/api/holds", "/api/holds/p1",
		"/api/holds/" + uuid, "/api/overview", "/api/session",
	} {
		if rr := rita.get(p); rr.Code != http.StatusOK {
			t.Errorf("GET %s = %d %.200s, want 200", p, rr.Code, rr.Body)
		}
	}

	// A commit author such as a bot is data too.
	g := newGuard(slog.New(slog.NewTextHandler(io.Discard, nil)))
	body := `{"commits":[{"author":"dependabot[bot]","sha":"` + strings.Repeat("ab12", 10) + `","subject":"bump x from 1.2.3 to 1.2.4"}]}`
	if ids := g.rulesIn([]byte(body)); len(ids) != 0 {
		t.Errorf("bot author tripped %v", ids)
	}
	// Why values are scanned and not the encoded text: the generic rule keys
	// on field names, so "author":"dependabot[bot]" (author -> auth, then a
	// 12+ character value) fires on the raw JSON.
	raw := g.scan.ScanContent(context.Background(), "response", []byte(body))
	if len(raw) == 0 || raw[0].RuleID != "generic-assigned-secret" {
		t.Errorf("expected the raw JSON to trip generic-assigned-secret on a field name, got %v", raw)
	}
}

func TestGuardPassesBodylessAndErrorResponses(t *testing.T) {
	f := newFixture(t, config.DashboardConfig{})
	secret, _ := f.token("rita", nil, auth.ScopeReview)
	c, csrf := f.login(secret)
	if rr := f.do("DELETE", "/api/session", "", withCookie(c), withCSRF(csrf), withOrigin("http://"+testHost)); rr.Code != http.StatusNoContent {
		t.Errorf("logout = %d, want 204 through the guard", rr.Code)
	}
	if rr := f.do("PUT", "/api/session", ""); rr.Code != http.StatusMethodNotAllowed || rr.Header().Get("Allow") == "" {
		t.Errorf("405 = %d allow=%q", rr.Code, rr.Header().Get("Allow"))
	}
}

func TestNewRequiresCompleteData(t *testing.T) {
	db := newFixture(t, config.DashboardConfig{}).db
	_, err := New(Options{Auth: db, Config: config.DashboardConfig{SessionTTL: time.Hour}, Data: Data{DB: db}})
	if err == nil {
		t.Error("New accepted Data with only a DB")
	}
}
