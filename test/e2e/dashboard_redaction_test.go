package e2e

// TestDashboardNeverServesRawSecrets: "an unredacted secret must never appear
// in HTML, logs or error pages". It drives the real `gateway serve` binary
// (ServeFixture), plants real-looking secrets from the red-team corpus in
// held pushes, then reads every dashboard page and every API response and
// looks for them.
//
// What counts as a leak. For each planted secret the scanner shows a masked
// form, secrets.Redact(secret): a visible prefix and suffix around asterisks.
// The test derives how much is visible from that masked string (characters
// before the first '*' and after the last '*'), never from a hard-coded
// length, so it follows Redact if Redact changes. The HIDDEN part is
// everything between them. A response leaks if it contains
//
//   - the full secret, or
//   - any 8-character window of the hidden part (a slice shorter than a full
//     secret still gives an attacker most of it).
//
// The visible prefix/suffix are not forbidden: the product deliberately shows
// them. The review and push tokens are forbidden in full too.
//
// Each response is checked as status line, headers, raw body and (for JSON)
// the decoded string values, so \u escapes cannot hide a match.
//
// The response guard (internal/dashboard/guard.go) is defence in depth. In the
// main subtest a "response withheld" 500 is a FAILURE: handlers themselves
// must not produce raw secrets. The adversarial subtest tolerates it.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
	"github.com/BibekTripathy/SecOpsPipeline/test/redteam"
)

const windowLen = 8

// secretSpec is one planted secret and what must never be shown of it.
type secretSpec struct {
	Name    string // corpus case it came from
	Raw     string
	Rule    string // rule the scanner should report
	Masked  string // secrets.Redact(Raw), what the dashboard may show
	Windows []string
}

// newSecretSpec derives the forbidden strings from the scanner's own masking.
func newSecretSpec(t *testing.T, c redteam.Case) secretSpec {
	t.Helper()
	masked := secrets.Redact(c.Secret)
	first, last := strings.Index(masked, "*"), strings.LastIndex(masked, "*")
	if first < 0 {
		t.Fatalf("%s: Redact hides nothing; test would forbid nothing", c.Name)
	}
	prefix, suffix := first, len(masked)-1-last
	hidden := c.Secret[prefix : len(c.Secret)-suffix]
	s := secretSpec{Name: c.Name, Raw: c.Secret, Rule: c.WantRule, Masked: masked}
	if len(hidden) < windowLen {
		s.Windows = []string{hidden}
	}
	for i := 0; i+windowLen <= len(hidden); i++ {
		s.Windows = append(s.Windows, hidden[i:i+windowLen])
	}
	if len(s.Windows) == 0 || s.Windows[0] == "" {
		t.Fatalf("%s: no hidden part to protect", c.Name)
	}
	return s
}

func corpusSpec(t *testing.T, name string) secretSpec {
	t.Helper()
	for _, c := range redteam.Positives() {
		if c.Name == name {
			return newSecretSpec(t, c)
		}
	}
	t.Fatalf("corpus case %q not found", name)
	return secretSpec{}
}

func corpusCase(t *testing.T, name string) redteam.Case {
	t.Helper()
	for _, c := range redteam.Positives() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("corpus case %q not found", name)
	return redteam.Case{}
}

// forbidden is the set of strings that must not appear anywhere.
type forbidden struct {
	specs  []secretSpec
	tokens map[string]string // name -> raw token, forbidden in full only
}

type leak struct {
	Secret string // secret name
	Kind   string // "full", "window N of the hidden part", "token"
	Where  string // status line | headers | body | json value | <caller's label>
	Text   string // the matched text (fake test data)
}

func (l leak) String() string {
	return fmt.Sprintf("%s: %s found in %s: %q", l.Secret, l.Kind, l.Where, l.Text)
}

// find reports every forbidden string present in text.
func (f forbidden) find(where, text string) []leak {
	var out []leak
	for _, s := range f.specs {
		if strings.Contains(text, s.Raw) {
			out = append(out, leak{s.Name, "full secret", where, s.Raw})
			continue
		}
		for i, w := range s.Windows {
			if strings.Contains(text, w) {
				out = append(out, leak{s.Name, fmt.Sprintf("hidden-part window %d (%d-char)", i, len(w)), where, w})
				break // one window is enough to name the secret
			}
		}
	}
	for name, raw := range f.tokens {
		if strings.Contains(text, raw) {
			out = append(out, leak{name, "token", where, raw})
		}
	}
	return out
}

// findResponse scans status line, headers, body and decoded JSON strings.
func (f forbidden) findResponse(label string, r *Response) []leak {
	var hdr strings.Builder
	_ = r.Header.Write(&hdr)
	var out []leak
	out = append(out, f.find(label+" status line", r.Proto+" "+r.Reason)...)
	out = append(out, f.find(label+" headers", hdr.String())...)
	out = append(out, f.find(label+" body", string(r.Body))...)
	if vals := jsonValues(r.Body); vals != "" {
		out = append(out, f.find(label+" decoded JSON values", vals)...)
	}
	return out
}

// jsonValues joins every string in a JSON document (keys and values) with
// newlines; "" if the body is not JSON.
func jsonValues(body []byte) string {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return ""
	}
	var sb strings.Builder
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			sb.WriteString(x + "\n")
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for k, e := range x {
				sb.WriteString(k + "\n")
				walk(e)
			}
		}
	}
	walk(v)
	return sb.String()
}

// collector sends requests, keeps every response, and checks each one.
type collector struct {
	t             *testing.T
	s             *Session
	fb            forbidden
	allowWithheld bool // adversarial subtest: a guard 500 is acceptable
	all           []collected
}

type collected struct {
	Label string
	Req   Request
	Resp  *Response
}

// do sends rq. wantStatus 0 means "any status, just record it". It reports a
// failure for a wrong status, a leak, or (unless allowed) a guard 500.
func (c *collector) do(label string, rq Request, wantStatus int) *Response {
	c.t.Helper()
	r := c.s.Send(c.t, rq)
	c.all = append(c.all, collected{label, rq, r})
	if wantStatus != 0 && r.Status != wantStatus {
		c.t.Errorf("%s: %s %s -> %d, want %d (body %.200s)", label, rq.Method, rq.Path, r.Status, wantStatus, r.Body)
	}
	if isWithheld(r) && !c.allowWithheld {
		c.t.Errorf("%s: %s %s answered with the guard's \"response withheld\" 500: a handler produced a credential", label, rq.Method, rq.Path)
	}
	for _, l := range c.fb.findResponse(label, r) {
		c.t.Errorf("LEAK in response %s (%s %s -> %d): %s", label, rq.Method, rq.Path, r.Status, l)
	}
	return r
}

func isWithheld(r *Response) bool { return strings.Contains(string(r.Body), "response withheld") }

// ---- API shapes -----------------------------------------------------------

type holdRow struct {
	ID            string  `json:"id"`
	Ref           string  `json:"ref"`
	FindingCount  int     `json:"finding_count"`
	WorstSeverity *string `json:"worst_severity"`
}

type holdsList struct {
	Holds []holdRow `json:"holds"`
}

type commitJSON struct {
	SHA             string  `json:"sha"`
	Author          string  `json:"author"`
	Subject         *string `json:"subject"`
	SubjectWithheld bool    `json:"subject_withheld"`
}

type findingJSON struct {
	Severity string `json:"severity"`
	RuleID   string `json:"rule_id"`
	Location string `json:"location"`
	Summary  string `json:"summary"`
}

type holdDetailJSON struct {
	ID       string        `json:"id"`
	Ref      string        `json:"ref"`
	State    string        `json:"state"`
	NewRev   string        `json:"new_rev"`
	Commits  []commitJSON  `json:"commits"`
	Findings []findingJSON `json:"findings"`
}

type auditPage struct {
	Total   int `json:"total"`
	Page    int `json:"page"`
	PerPage int `json:"per_page"`
	Entries []struct {
		Verdict string `json:"verdict"`
		Ref     string `json:"ref"`
	} `json:"entries"`
}

func decode[T any](t *testing.T, r *Response) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(r.Body, &v); err != nil {
		t.Fatalf("decode %.200s: %v", r.Body, err)
	}
	return v
}

// allAuditPages reads /api/audit with a small per_page until it runs past the
// end, so several pages are covered. It returns the number of pages read.
func (c *collector) allAuditPages(label string) int {
	c.t.Helper()
	const per = 2
	for page := 1; ; page++ {
		r := c.do(fmt.Sprintf("%s page %d", label, page),
			Request{Method: "GET", Path: fmt.Sprintf("/api/audit?page=%d&per_page=%d", page, per)}, 0)
		if r.Status != http.StatusOK {
			return page
		}
		p := decode[auditPage](c.t, r)
		if len(p.Entries) < per || page > 50 {
			return page
		}
	}
}

// ---- test -------------------------------------------------------------------

func TestDashboardNeverServesRawSecrets(t *testing.T) {
	testPlantedSecrets(t)
}

// checkOutputs applies the forbidden set to the serve logs and the audit file.
func checkOutputs(t *testing.T, f *ServeFixture, fb forbidden, allowGuardLog bool) {
	t.Helper()
	logs := f.Logs()
	for _, l := range fb.find("serve process logs (stdout+stderr)", logs) {
		t.Errorf("LEAK: %s", l)
	}
	if strings.Contains(logs, "response withheld") && !allowGuardLog {
		t.Errorf("serve logs contain a \"response withheld\" line (the guard fired):\n%s", grepLines(logs, "response withheld"))
	}
	b, err := os.ReadFile(f.AuditPath())
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	for _, l := range fb.find("audit log file", string(b)) {
		t.Errorf("LEAK: %s", l)
	}
}

func grepLines(s, sub string) string {
	var out []string
	for _, ln := range strings.Split(s, "\n") {
		if strings.Contains(ln, sub) {
			out = append(out, ln)
		}
	}
	return strings.Join(out, "\n")
}

var assetRef = regexp.MustCompile(`(?:src|href)="(/dashboard/[^"]+)"`)

func testPlantedSecrets(t *testing.T) {
	f := newServeFixture(t)
	wt := f.NewWorkTree(t)

	// --- secrets, from the red-team corpus -----------------------------------
	// File secrets reuse the corpus case's own path and content, so the files
	// are of different types (.env, .sh, .yaml, .yml, .go, .env.production).
	cAWS := corpusCase(t, "aws-key-in-dotenv")
	cGH := corpusCase(t, "github-token-ghp")
	cSlack := corpusCase(t, "slack-bot-token")
	cPW := corpusCase(t, "password-assignment")
	cJWT := corpusCase(t, "jwt-in-source")
	cAWSSecret := corpusCase(t, "aws-secret-in-dotenv")
	subj := corpusSpec(t, "stripe-live-key")        // in a commit SUBJECT
	body := corpusSpec(t, "google-api-key-in-html") // in a commit BODY
	specs := []secretSpec{
		newSecretSpec(t, cAWS), newSecretSpec(t, cGH), newSecretSpec(t, cSlack), newSecretSpec(t, cPW),
		newSecretSpec(t, cJWT), newSecretSpec(t, cAWSSecret), subj, body,
	}
	fb := forbidden{specs: specs, tokens: map[string]string{
		"review-token": f.ReviewToken, "push-token": f.PushToken,
	}}
	for _, s := range specs {
		f.Plant(s.Raw)
	}

	// --- hold 1: a NEW branch ---------------------------------------------------
	wt.Commit(t, "initial scaffold", map[string]string{"README.md": "# api\n"})
	if out, err := wt.Push("main"); err != nil {
		t.Fatalf("clean push of main was refused: %v\n%s", err, out)
	}
	f.WaitUpstreamRev(t, "refs/heads/main", wt.Git(t, "rev-parse", "HEAD")[:40], 10*time.Second)

	wt.Git(t, "checkout", "--quiet", "-b", "feature/billing")
	wt.Commit(t, "add environment config", map[string]string{cAWS.Path: cAWS.Content})
	wt.Commit(t, "add release script", map[string]string{cGH.Path: cGH.Content})
	wt.Commit(t, "wire up slack bot", map[string]string{cSlack.Path: cSlack.Content})
	wt.Commit(t, "tune database settings", map[string]string{cPW.Path: cPW.Content})
	wt.Commit(t, "rotate billing key "+subj.Raw, map[string]string{"docs/billing.txt": "billing key rotated\n"})
	wt.Commit(t, "document deploy steps\n\nTemporary key for testing: "+body.Raw, map[string]string{"docs/deploy.txt": "deploy notes\n"})
	wt.Commit(t, "polish readme", map[string]string{"README.md": "# api\n\nmore text\n"})
	if out, err := wt.Push("feature/billing"); err == nil {
		t.Fatalf("push of feature/billing was not held:\n%s", out)
	}
	if got := f.UpstreamRev("refs/heads/feature/billing"); got != "" {
		t.Fatalf("held branch reached upstream: %s", got)
	}

	// --- hold 2: an UPDATE to the existing branch main --------------------------
	wt.Git(t, "checkout", "--quiet", "main")
	wt.Commit(t, "add session helper", map[string]string{cJWT.Path: cJWT.Content})
	wt.Commit(t, "add production env", map[string]string{cAWSSecret.Path: cAWSSecret.Content})
	wt.Commit(t, "update changelog", map[string]string{"CHANGELOG.md": "- things\n"})
	mainHead := strings.TrimSpace(wt.Git(t, "rev-parse", "HEAD"))
	if out, err := wt.Push("main"); err == nil {
		t.Fatalf("update of main was not held:\n%s", out)
	}

	// --- log in as the browser does, confirm the holds ---------------------------
	s := f.Login(t)
	c := &collector{t: t, s: s, fb: fb}

	list := decode[holdsList](t, c.do("GET /api/holds (before decisions)", Request{Method: "GET", Path: "/api/holds"}, 200))
	if len(list.Holds) != 2 {
		t.Fatalf("want 2 pending holds, got %+v", list.Holds)
	}
	idByRef := map[string]string{}
	for _, h := range list.Holds {
		idByRef[h.Ref] = h.ID
		if h.FindingCount == 0 || h.WorstSeverity == nil {
			t.Errorf("hold %s (%s) shows no findings: %+v", h.ID, h.Ref, h)
		}
	}
	feat, mainID := idByRef["refs/heads/feature/billing"], idByRef["refs/heads/main"]
	if feat == "" || mainID == "" {
		t.Fatalf("holds by ref = %v, want feature/billing and main", idByRef)
	}
	holdIDs := []string{feat, mainID}

	// --- HTML and static assets ----------------------------------------------
	idx := c.do("GET /dashboard/", Request{Method: "GET", Path: "/dashboard/"}, 200)
	if !strings.Contains(string(idx.Body), `id="root"`) {
		t.Errorf("index.html has no #root: the SPA shell is not being served")
	}
	c.do("GET /dashboard/ (no session)", Request{Method: "GET", Path: "/dashboard/", NoCookies: true}, 200)
	c.do("GET /dashboard (no slash)", Request{Method: "GET", Path: "/dashboard"}, 0)
	for _, id := range holdIDs {
		c.do("GET SPA deep link hold", Request{Method: "GET", Path: "/dashboard/holds/" + id}, 200)
	}
	c.do("GET SPA deep link unknown hold", Request{Method: "GET", Path: "/dashboard/holds/does-not-exist"}, 200)
	c.do("GET SPA /dashboard/audit", Request{Method: "GET", Path: "/dashboard/audit"}, 200)
	c.do("GET SPA /dashboard/nonexistent", Request{Method: "GET", Path: "/dashboard/nonexistent"}, 200)
	assets := assetRef.FindAllStringSubmatch(string(idx.Body), -1)
	if len(assets) == 0 {
		t.Errorf("index.html references no /dashboard/ assets")
	}
	for _, m := range assets {
		r := c.do("GET asset "+m[1], Request{Method: "GET", Path: m[1]}, 200)
		if len(r.Body) == 0 {
			t.Errorf("asset %s is empty", m[1])
		}
	}
	c.do("GET missing asset", Request{Method: "GET", Path: "/dashboard/assets/missing-0000.js"}, 404)
	c.do("POST /dashboard/ (wrong method)", Request{Method: "POST", Path: "/dashboard/"}, 405)

	// --- session endpoints -------------------------------------------------------
	c.do("POST /api/session (login again)", Request{Method: "POST", Path: "/api/session", JSON: map[string]string{"token": f.ReviewToken}}, 200)
	// Login replaced the cookie; the CSRF token of the new session is needed.
	cur := decode[struct {
		CSRF string `json:"csrf_token"`
	}](t, c.do("GET /api/session", Request{Method: "GET", Path: "/api/session"}, 200))
	s.CSRF = cur.CSRF
	c.do("POST /api/session bad token", Request{Method: "POST", Path: "/api/session", JSON: map[string]string{"token": "sqg_" + strings.Repeat("x", 43)}, NoCookies: true}, 401)
	c.do("POST /api/session push-only token", Request{Method: "POST", Path: "/api/session", JSON: map[string]string{"token": f.PushToken}, NoCookies: true}, 403)
	c.do("POST /api/session wrong content type", Request{Method: "POST", Path: "/api/session", Body: []byte("token=x"), ContentType: "text/plain", NoCookies: true}, 415)
	c.do("POST /api/session foreign origin", Request{Method: "POST", Path: "/api/session", JSON: map[string]string{"token": f.ReviewToken}, Header: map[string]string{"Origin": "http://evil.example"}, NoCookies: true}, 403)
	c.do("POST /api/session bad JSON", Request{Method: "POST", Path: "/api/session", Body: []byte("{"), ContentType: "application/json", NoCookies: true}, 400)
	c.do("DELETE /api/session (no CSRF)", Request{Method: "DELETE", Path: "/api/session", NoCSRF: true}, 403)
	// Log out a throwaway session so the main one keeps working.
	s2 := f.Login(t)
	c2 := &collector{t: t, s: s2, fb: fb}
	c2.do("DELETE /api/session", Request{Method: "DELETE", Path: "/api/session"}, 204)
	c2.do("GET /api/session after logout", Request{Method: "GET", Path: "/api/session"}, 401)
	c.all = append(c.all, c2.all...)

	// --- read endpoints ----------------------------------------------------------
	c.do("GET /api/holds", Request{Method: "GET", Path: "/api/holds"}, 200)
	details := map[string]holdDetailJSON{}
	for _, id := range holdIDs {
		details[id] = decode[holdDetailJSON](t, c.do("GET /api/holds/"+id, Request{Method: "GET", Path: "/api/holds/" + id}, 200))
	}
	c.do("GET /api/holds/<unknown>", Request{Method: "GET", Path: "/api/holds/does-not-exist"}, 404)
	pages := c.allAuditPages("GET /api/audit")
	if pages < 3 {
		t.Errorf("audit read in %d page(s) of 2; want several (fixture should have 3+ entries)", pages)
	}
	c.do("GET /api/audit per_page=0", Request{Method: "GET", Path: "/api/audit?per_page=0"}, 400)
	c.do("GET /api/overview", Request{Method: "GET", Path: "/api/overview"}, 200)

	// --- error paths -------------------------------------------------------------
	c.do("GET /api/x unknown route", Request{Method: "GET", Path: "/api/x"}, 404)
	c.do("DELETE /api/overview wrong method", Request{Method: "DELETE", Path: "/api/overview"}, 405)
	c.do("POST /api/audit wrong method", Request{Method: "POST", Path: "/api/audit", JSON: map[string]string{}}, 405)
	c.do("GET /api/holds (no session)", Request{Method: "GET", Path: "/api/holds", NoCookies: true}, 401)
	c.do("GET /api/audit (no session)", Request{Method: "GET", Path: "/api/audit", NoCookies: true}, 401)
	approve := func(id string) string { return "/api/holds/" + id + "/approve" }
	reject := func(id string) string { return "/api/holds/" + id + "/reject" }
	c.do("approve without CSRF", Request{Method: "POST", Path: approve(mainID), JSON: map[string]string{"note": "ok"}, NoCSRF: true}, 403)
	c.do("approve wrong content type", Request{Method: "POST", Path: approve(mainID), Body: []byte(`{"note":"ok"}`), ContentType: "text/plain"}, 415)
	c.do("approve empty note", Request{Method: "POST", Path: approve(mainID), JSON: map[string]string{"note": ""}}, 400)
	c.do("approve bad JSON", Request{Method: "POST", Path: approve(mainID), Body: []byte("{"), ContentType: "application/json"}, 400)
	c.do("approve unknown hold", Request{Method: "POST", Path: approve("does-not-exist"), JSON: map[string]string{"note": "ok"}}, 404)
	// A note holding a credential is refused naming the rule and a masked
	// excerpt; the raw value must not come back (and is checked below).
	for _, sp := range []secretSpec{specs[0], specs[1]} {
		r := c.do("approve note with secret "+sp.Name, Request{Method: "POST", Path: approve(mainID), JSON: map[string]string{"note": "looks fine, the key is " + sp.Raw}}, 400)
		if !strings.Contains(string(r.Body), sp.Rule) || !strings.Contains(string(r.Body), sp.Masked) {
			t.Errorf("note-with-secret error for %s should name rule %q and the masked excerpt %q, got %s", sp.Name, sp.Rule, sp.Masked, r.Body)
		}
	}
	c.do("reject note with secret", Request{Method: "POST", Path: reject(feat), JSON: map[string]string{"note": `password: "` + cPW.Secret + `"`}}, 400) // quoted: the generic rule needs quotes

	// --- positive checks: the test must not pass by showing nothing -----------------
	assertFindingsShown(t, specs, details, feat, mainID)

	// --- decisions, then re-fetch everything that changes ----------------------------
	c.do("approve main hold", Request{Method: "POST", Path: approve(mainID), JSON: map[string]string{"note": "reviewed: fixture credentials, approved"}}, 202)
	c.do("reject feature hold", Request{Method: "POST", Path: reject(feat), JSON: map[string]string{"note": "real credentials in history, rejected"}}, 200)
	c.do("approve main hold again (idempotent)", Request{Method: "POST", Path: approve(mainID), JSON: map[string]string{"note": "again"}}, 200)
	c.do("approve rejected hold (conflict)", Request{Method: "POST", Path: approve(feat), JSON: map[string]string{"note": "too late"}}, 409)
	c.do("reject approved hold (conflict)", Request{Method: "POST", Path: reject(mainID), JSON: map[string]string{"note": "too late"}}, 409)

	// --- expire: error paths on resolved holds, then a real expire of a spare hold ---
	expire := func(id string) string { return "/api/holds/" + id + "/expire" }
	c.do("expire without CSRF", Request{Method: "POST", Path: expire(mainID), JSON: map[string]string{"note": "ok"}, NoCSRF: true}, 403)
	c.do("expire wrong content type", Request{Method: "POST", Path: expire(mainID), Body: []byte(`{"note":"ok"}`), ContentType: "text/plain"}, 415)
	c.do("expire empty note", Request{Method: "POST", Path: expire(mainID), JSON: map[string]string{"note": ""}}, 400)
	c.do("expire unknown hold", Request{Method: "POST", Path: expire("does-not-exist"), JSON: map[string]string{"note": "ok"}}, 404)
	for _, sp := range []secretSpec{specs[0], specs[1]} {
		r := c.do("expire note with secret "+sp.Name, Request{Method: "POST", Path: expire(mainID), JSON: map[string]string{"note": "dropping it, the key is " + sp.Raw}}, 400)
		if !strings.Contains(string(r.Body), sp.Rule) || !strings.Contains(string(r.Body), sp.Masked) {
			t.Errorf("note-with-secret error for %s should name rule %q and the masked excerpt %q, got %s", sp.Name, sp.Rule, sp.Masked, r.Body)
		}
	}
	c.do("expire approved hold (conflict)", Request{Method: "POST", Path: expire(mainID), JSON: map[string]string{"note": "too late"}}, 409)
	c.do("expire rejected hold (conflict)", Request{Method: "POST", Path: expire(feat), JSON: map[string]string{"note": "too late"}}, 409)

	// A third hold, created after the two above are decided so the earlier
	// accounting is untouched, is expired for real.
	wt.Git(t, "checkout", "--quiet", "-b", "feature/spare")
	wt.Commit(t, "spare experiment", map[string]string{"spare/release.sh": cGH.Content + "\n# spare\n"})
	if out, err := wt.Push("feature/spare"); err == nil {
		t.Fatalf("push of feature/spare was not held:\n%s", out)
	}
	spare := ""
	for _, h := range decode[holdsList](t, c.do("GET /api/holds (spare)", Request{Method: "GET", Path: "/api/holds"}, 200)).Holds {
		if h.Ref == "refs/heads/feature/spare" {
			spare = h.ID
		}
	}
	if spare == "" {
		t.Fatal("the spare hold is not listed")
	}
	c.do("expire spare hold", Request{Method: "POST", Path: expire(spare), JSON: map[string]string{"note": "abandoned experiment"}}, 200)
	c.do("expire spare hold again (idempotent)", Request{Method: "POST", Path: expire(spare), JSON: map[string]string{"note": "again"}}, 200)
	if d := decode[holdDetailJSON](t, c.do("GET spare hold (after expire)", Request{Method: "GET", Path: "/api/holds/" + spare}, 200)); d.State != "expired" {
		t.Errorf("spare hold state = %q, want expired", d.State)
	}
	if got := f.UpstreamRev("refs/heads/feature/spare"); got != "" {
		t.Errorf("expired branch reached upstream: %s", got)
	}

	f.WaitUpstreamRev(t, "refs/heads/main", mainHead, 15*time.Second) // approval really forwards
	if got := f.UpstreamRev("refs/heads/feature/billing"); got != "" {
		t.Errorf("rejected branch reached upstream: %s", got)
	}

	c.do("GET /api/holds (after decisions)", Request{Method: "GET", Path: "/api/holds"}, 200)
	for _, id := range holdIDs {
		d := decode[holdDetailJSON](t, c.do("GET /api/holds/"+id+" (after decision)", Request{Method: "GET", Path: "/api/holds/" + id}, 200))
		if want := map[string]string{mainID: "approved", feat: "rejected"}[id]; d.State != want {
			t.Errorf("hold %s state = %q, want %q", id, d.State, want)
		}
	}
	c.allAuditPages("GET /api/audit (after decisions)")
	c.do("GET /api/overview (after decisions)", Request{Method: "GET", Path: "/api/overview"}, 200)

	// --- logs and audit file --------------------------------------------------------
	checkOutputs(t, f, fb, false)

	// Summarise coverage so a reader can see what "every response" meant.
	routes := map[string]bool{}
	for _, x := range c.all {
		routes[x.Req.Method+" "+x.Resp.Reason[:3]+" "+x.Label] = true
	}
	t.Logf("checked %d responses against %d secrets (%d forbidden strings) and the token pair; logs %d bytes",
		len(c.all), len(specs), forbiddenCount(fb), len(f.Logs()))
	if testing.Verbose() {
		var lines []string
		for _, x := range c.all {
			lines = append(lines, fmt.Sprintf("  %-4s %-50s -> %d", x.Req.Method, x.Req.Path, x.Resp.Status))
		}
		sort.Strings(lines)
		t.Logf("routes covered:\n%s", strings.Join(lines, "\n"))
	}
}

func forbiddenCount(fb forbidden) int {
	n := len(fb.tokens)
	for _, s := range fb.specs {
		n += 1 + len(s.Windows)
	}
	return n
}

// assertFindingsShown proves the dashboard shows what it should: masked
// excerpts and rule ids of every planted secret, a withheld subject for the
// commit whose message holds a secret, and the other subjects in full.
func assertFindingsShown(t *testing.T, specs []secretSpec, details map[string]holdDetailJSON, feat, mainID string) {
	t.Helper()
	var summaries, rules []string
	for _, d := range details {
		for _, fi := range d.Findings {
			summaries = append(summaries, fi.Summary)
			rules = append(rules, fi.RuleID)
		}
	}
	allSummaries, allRules := strings.Join(summaries, "\n"), strings.Join(rules, "\n")
	for _, sp := range specs {
		if !strings.Contains(allSummaries, sp.Masked) {
			t.Errorf("no finding shows the masked excerpt %q of %s", sp.Masked, sp.Name)
		}
		if !strings.Contains(allRules, sp.Rule) {
			t.Errorf("no finding has rule id %q (%s)", sp.Rule, sp.Name)
		}
	}

	subjectOf := func(d holdDetailJSON) (shown []string, withheld int) {
		for _, c := range d.Commits {
			if c.SubjectWithheld {
				withheld++
				if c.Subject != nil {
					t.Errorf("commit %s: subject_withheld is true but a subject is present", c.SHA)
				}
				continue
			}
			if c.Subject == nil {
				t.Errorf("commit %s: subject null but not marked withheld", c.SHA)
				continue
			}
			shown = append(shown, *c.Subject)
		}
		return
	}
	shown, withheld := subjectOf(details[feat])
	// The subject-secret commit and the body-secret commit both have findings
	// pointing at the message, so both are withheld; the other five show.
	if withheld != 2 {
		t.Errorf("feature/billing: %d commit subjects withheld, want 2 (subject secret and body secret)", withheld)
	}
	for _, want := range []string{"add environment config", "add release script", "wire up slack bot", "tune database settings", "polish readme"} {
		if !contains(shown, want) {
			t.Errorf("feature/billing: subject %q not shown (shown: %q)", want, shown)
		}
	}
	for _, s := range shown {
		if strings.Contains(s, "rotate billing key") || strings.Contains(s, "document deploy steps") {
			t.Errorf("feature/billing: subject of a commit with a secret in its message is shown: %q", s)
		}
	}
	shown, withheld = subjectOf(details[mainID])
	if withheld != 0 {
		t.Errorf("main: %d subjects withheld, want 0 (its secrets are in files)", withheld)
	}
	for _, want := range []string{"add session helper", "add production env", "update changelog"} {
		if !contains(shown, want) {
			t.Errorf("main: subject %q not shown (shown: %q)", want, shown)
		}
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
