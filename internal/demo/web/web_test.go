package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

func wantHeaders(t *testing.T, rr *httptest.ResponseRecorder, what string) {
	t.Helper()
	wantOtherHeaders(t, rr, what)
	if got, want := rr.Header().Get("Content-Security-Policy"), securityHeaders["Content-Security-Policy"]; got != want {
		t.Errorf("%s: CSP = %q, want %q", what, got, want)
	}
	if csp := rr.Header().Get("Content-Security-Policy"); strings.Contains(csp, "script") || !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("%s: CSP %q must have no script source", what, csp)
	}
}

// wantOtherHeaders checks every security header except the CSP.
func wantOtherHeaders(t *testing.T, rr *httptest.ResponseRecorder, what string) {
	t.Helper()
	for k, v := range securityHeaders {
		if k == "Content-Security-Policy" {
			continue
		}
		if got := rr.Header().Get(k); got != v {
			t.Errorf("%s: header %s = %q, want %q", what, k, got, v)
		}
	}
}

func TestLandingPage(t *testing.T) {
	e := newEnv(t, envOpts{})
	rr := e.get("/")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET / = %d", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q", ct)
	}
	body := rr.Body.String()
	for _, want := range []string{
		"Public demo. Everything here is wiped every 6h; next reset at 2026-03-01 12:00 UTC",
		"/demo/holds", "/demo/upstream",
		publicURL + "/" + demoRepo + ".git",
		"git init", "git -c user.name=visitor -c user.email=visitor@example.invalid commit",
		"AWS's own published example values", "grant nothing",
		"/static/demo.css",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("landing page lacks %q", want)
		}
	}
	// The live feed is the one script on the site: exactly one same-origin
	// script tag, no inline body. (Every other page still has none.)
	if n := strings.Count(strings.ToLower(body), "<script"); n != 1 || !strings.Contains(body, `<script src="/static/feed.js" defer></script>`) {
		t.Errorf("landing page must have exactly one script, /static/feed.js; found %d", n)
	}
	wantOtherHeaders(t, rr, "landing")
	if got := rr.Header().Get("Content-Security-Policy"); got != landingCSP {
		t.Errorf("landing CSP = %q, want %q", got, landingCSP)
	}

	// Three distinct random branches, regenerated at every page load.
	branchRe := regexp.MustCompile(`HEAD:refs/heads/(try/[0-9a-f]{8})`)
	b1 := branchRe.FindAllStringSubmatch(body, -1)
	if len(b1) != 3 {
		t.Fatalf("found %d push commands, want 3", len(b1))
	}
	seen := map[string]bool{}
	for _, m := range b1 {
		seen[m[1]] = true
	}
	if len(seen) != 3 {
		t.Errorf("branches %v are not 3 distinct names", b1)
	}
	b2 := branchRe.FindAllStringSubmatch(e.get("/").Body.String(), -1)
	if len(b2) == 3 && b2[0][1] == b1[0][1] && b2[1][1] == b1[1][1] && b2[2][1] == b1[2][1] {
		t.Error("a second page load repeated the same branches")
	}
}

func TestLandingUsesFirstSortedDemoRepo(t *testing.T) {
	e := newEnv(t, envOpts{extraDemoRepos: []string{"demo/aaa"}})
	if body := e.get("/").Body.String(); !strings.Contains(body, publicURL+"/demo/aaa.git") || strings.Contains(body, "/demo/playground.git") {
		t.Errorf("landing page should use the first sorted demo repo:\n%s", body)
	}
}

// The landing page promises what each snippet triggers; this checks the promise
// against the real secrets scanner and the shipped demo policy.
func TestSnippetsTriggerWhatTheyPromise(t *testing.T) {
	pol, err := policy.Load(filepath.Join("..", "..", "..", "deploy", "demo", "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	snips, err := newSnippets(publicURL, demoRepo)
	if err != nil {
		t.Fatal(err)
	}
	sc := gateway.NewSecretsScanner(nil)
	for _, sp := range snips {
		fs := sc.ScanContent(context.Background(), sp.File, []byte(sp.Content))
		for i := range fs {
			fs[i].Scanner = sc.Name() // the scanner pool stamps this on every finding
		}
		got := pol.Evaluate(fs, 0).Verdict
		if string(got) != sp.Verdict {
			t.Errorf("snippet %d (%s): verdict %s, page promises %s; findings %v", sp.Number, sp.Title, got, sp.Verdict, fs)
		}
		if !strings.Contains(sp.Script, strings.TrimSuffix(sp.Content, "\n")) {
			t.Errorf("snippet %d: the script does not write the checked content", sp.Number)
		}
	}
	want := []string{"release", "hold", "block"}
	for i, sp := range snips {
		if sp.Verdict != want[i] {
			t.Errorf("snippet %d promises %s, want %s", i+1, sp.Verdict, want[i])
		}
	}
	// The example values really are the documented AWS ones.
	if !strings.Contains(snips[1].Content, "AKIAIOSFODNN7EXAMPLE") ||
		!strings.Contains(snips[2].Content, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY") {
		t.Error("snippets must use AWS's documented example values")
	}
}

func TestStaticCSS(t *testing.T) {
	e := newEnv(t, envOpts{})
	rr := e.get("/static/demo.css")
	if rr.Code != http.StatusOK || !strings.HasPrefix(rr.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("css = %d %q", rr.Code, rr.Header().Get("Content-Type"))
	}
	wantHeaders(t, rr, "css")
	if strings.Contains(rr.Body.String(), "@import") || strings.Contains(rr.Body.String(), "url(") {
		t.Error("css must not load anything else")
	}
}

func TestForbiddenPathsAre404(t *testing.T) {
	e := newEnv(t, envOpts{})
	paths := []string{"/metrics", "/healthz", "/readyz", "/api/overview", "/api/holds", "/dashboard/", "/dashboard",
		"/login", "/api/session", "/api/tokens", "/x", "/demo", "/demo/", "/static/", "/static/other.css", "/demo/holds/", "/favicon.ico"}
	for _, p := range paths {
		for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
			req := httptest.NewRequest(m, p, strings.NewReader(""))
			rr := e.do(req)
			if rr.Code != http.StatusNotFound {
				t.Errorf("%s %s = %d, want 404", m, p, rr.Code)
			}
			if strings.TrimSpace(rr.Body.String()) != "404 page not found" {
				t.Errorf("%s %s body = %q", m, p, rr.Body)
			}
		}
	}
	wantHeaders(t, e.get("/metrics"), "404")
}

func TestSecurityHeadersOnEveryStatus(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.addHold("p1", demoRepo, "refs/heads/try/a", store.HeldPending, awsFinding())
	f := e.loadForm("p1")

	wantHeaders(t, e.get("/demo/holds"), "list")
	wantHeaders(t, e.get("/demo/holds/p1"), "hold")
	wantHeaders(t, e.get("/demo/upstream"), "upstream")
	wantHeaders(t, e.get("/nothing"), "404")
	rr := e.post("p1", "approve", "ok", f, postOpts{origin: ptr("https://evil.test")})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("foreign origin = %d", rr.Code)
	}
	wantHeaders(t, rr, "403")
}

func TestHoldsListAndShow(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.addHold("pend1", demoRepo, "refs/heads/try/aa", store.HeldPending, awsFinding())
	e.addHold("done1", demoRepo, "refs/heads/try/bb", store.HeldRejected)
	e.addHold("other1", otherRepo, "refs/heads/main", store.HeldPending, awsFinding())

	rr := e.get("/demo/holds")
	if rr.Code != http.StatusOK || !strings.HasPrefix(rr.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("list = %d %q", rr.Code, rr.Header().Get("Content-Type"))
	}
	body := rr.Body.String()
	for _, want := range []string{"pend1", "done1", "try/aa", "pending", "rejected", demoRepo, "Public demo."} {
		if !strings.Contains(body, want) {
			t.Errorf("list lacks %q", want)
		}
	}
	if strings.Contains(body, "other1") || strings.Contains(body, otherRepo) {
		t.Error("the list shows a hold of a non-demo repo")
	}
	if strings.Index(body, "pend1") > strings.Index(body, "done1") {
		t.Error("pending holds should come first")
	}

	rr = e.get("/demo/holds/pend1")
	if rr.Code != http.StatusOK {
		t.Fatalf("show = %d", rr.Code)
	}
	body = rr.Body.String()
	for _, want := range []string{"aws-access-key-id", "AKIA************MPLE", "creds.txt:1",
		`action="/demo/holds/pend1/approve"`, `action="/demo/holds/pend1/reject"`, `name="note"`, "required"} {
		if !strings.Contains(body, want) {
			t.Errorf("hold page lacks %q", want)
		}
	}
	if strings.Contains(body, exampleKeyID) {
		t.Error("hold page shows an unmasked key")
	}
	if c := rr.Result().Cookies(); len(c) != 1 || c[0].Name != "demo_csrf" || !c[0].Secure || !c[0].HttpOnly ||
		c[0].SameSite != http.SameSiteStrictMode || c[0].Path != "/demo/" {
		t.Errorf("csrf cookie = %+v", c)
	}
	// A decided hold shows no forms.
	if body := e.get("/demo/holds/done1").Body.String(); strings.Contains(body, "<form") {
		t.Error("a decided hold offers forms")
	}
}

func TestNonDemoAndUnknownHoldsAreIdentical404(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.addHold("other1", otherRepo, "refs/heads/main", store.HeldPending, awsFinding())
	e.addHold("mine", demoRepo, "refs/heads/try/x", store.HeldPending, awsFinding())
	f := e.loadForm("mine")

	a, b := e.get("/demo/holds/other1"), e.get("/demo/holds/nope")
	if a.Code != http.StatusNotFound || b.Code != http.StatusNotFound || a.Body.String() != b.Body.String() {
		t.Errorf("GET other=%d %q unknown=%d %q", a.Code, a.Body, b.Code, b.Body)
	}
	for _, verb := range []string{"approve", "reject"} {
		a := e.post("other1", verb, "a note", f, postOpts{})
		b := e.post("nope", verb, "a note", f, postOpts{})
		if a.Code != http.StatusNotFound || b.Code != http.StatusNotFound || a.Body.String() != b.Body.String() {
			t.Errorf("POST %s other=%d unknown=%d", verb, a.Code, b.Code)
		}
	}
	if e.state("other1") != store.HeldPending {
		t.Error("a non-demo hold was decided through the public page")
	}
}

func TestOriginChecked(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.addHold("p1", demoRepo, "refs/heads/try/a", store.HeldPending, awsFinding())
	f := e.loadForm("p1")
	for name, o := range map[string]postOpts{
		"missing":      {origin: ptr("")},
		"foreign":      {origin: ptr("https://evil.test")},
		"wrong scheme": {origin: ptr("http://demo.example.test")},
		"with path":    {origin: ptr(publicURL + "/")},
	} {
		rr := e.post("p1", "approve", "a fine note", f, o)
		if rr.Code != http.StatusForbidden {
			t.Errorf("%s origin: %d, want 403", name, rr.Code)
		}
	}
	if e.state("p1") != store.HeldPending {
		t.Error("a request with a bad origin decided the hold")
	}
}

func TestCSRFChecked(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.addHold("p1", demoRepo, "refs/heads/try/a", store.HeldPending, awsFinding())
	f := e.loadForm("p1")

	other, _ := newToken()
	cases := map[string]postOpts{
		"no field":        {noField: true},
		"wrong field":     {field: strings.Repeat("a", 64)},
		"no cookie":       {cookie: &http.Cookie{Name: "other", Value: "x"}},
		"foreign cookie":  {cookie: &http.Cookie{Name: csrfCookie, Value: other}},
		"malformed token": {cookie: &http.Cookie{Name: csrfCookie, Value: "abc"}},
	}
	for name, o := range cases {
		rr := e.post("p1", "approve", "a fine note", f, o)
		if rr.Code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", name, rr.Code)
		}
	}
	if e.state("p1") != store.HeldPending {
		t.Error("a request with a bad CSRF pair decided the hold")
	}
}

func TestCSRFFromBeforeAResetIsRefused(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.addHold("p1", demoRepo, "refs/heads/try/a", store.HeldPending, awsFinding())
	old := e.loadForm("p1")

	e.h.Reset()

	rr := e.post("p1", "approve", "a fine note", old, postOpts{})
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "Reload") {
		t.Fatalf("old form after a reset = %d, want 403 asking to reload:\n%s", rr.Code, rr.Body)
	}
	// Reloading (with the cookie the browser still has) gives a working form.
	fresh := e.loadForm("p1", old.cookie)
	if fresh.field == old.field {
		t.Error("the form token did not change with the epoch")
	}
	if rr := e.post("p1", "reject", "a fine note", fresh, postOpts{}); rr.Code != http.StatusSeeOther {
		t.Errorf("after reload = %d, want 303", rr.Code)
	}
}

func TestApproveAndRejectRecordTheVisitor(t *testing.T) {
	for _, verb := range []string{"approve", "reject"} {
		t.Run(verb, func(t *testing.T) {
			e := newEnv(t, envOpts{})
			e.addHold("p1", demoRepo, "refs/heads/try/a", store.HeldPending, awsFinding())
			f := e.loadForm("p1")

			rr := e.post("p1", verb, "reviewed on the demo page", f, postOpts{})
			if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/demo/holds/p1" {
				t.Fatalf("%s = %d Location %q: %s", verb, rr.Code, rr.Header().Get("Location"), rr.Body)
			}
			wantState := map[string]store.HeldState{"approve": store.HeldApproved, "reject": store.HeldRejected}[verb]
			if got := e.state("p1"); got != wantState {
				t.Errorf("state = %s, want %s", got, wantState)
			}
			hp, _ := e.db.HeldPushByID(context.Background(), "p1")
			if hp.ResolvedBy != e.userID {
				t.Errorf("resolved_by = %q, want the reserved visitor user %q", hp.ResolvedBy, e.userID)
			}
			var found bool
			for _, a := range e.audit() {
				if a.Actor == "demo-visitor:h203.0.113.5" && (a.Verdict == "approved" || a.Verdict == "rejected") {
					found = true
					joined := strings.Join(a.Reasons, "|")
					if !strings.Contains(joined, "via: public demo page") || !strings.Contains(joined, "note: reviewed on the demo page") {
						t.Errorf("audit reasons = %v", a.Reasons)
					}
				}
			}
			if !found {
				t.Errorf("no audit entry for the visitor: %+v", e.audit())
			}
			if verb == "approve" {
				if out, err := gitOut(e.upstream, "rev-parse", "--verify", "--quiet", "refs/heads/try/a"); err != nil {
					t.Errorf("approved push is not upstream: %v %s", err, out)
				}
			}
			// The raw address is nowhere in the log or the audit file.
			raw, _ := os.ReadFile(e.auditPath)
			if strings.Contains(string(raw)+e.logs.String(), "203.0.113.5:") {
				t.Error("a raw visitor address was written")
			}
		})
	}
}

func TestNoteRules(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.addHold("p1", demoRepo, "refs/heads/try/a", store.HeldPending, awsFinding())
	f := e.loadForm("p1")

	rr := e.post("p1", "approve", "   ", f, postOpts{})
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "a note is required") {
		t.Errorf("empty note = %d: %s", rr.Code, rr.Body)
	}
	rr = e.post("p1", "reject", strings.Repeat("x", gateway.MaxNoteLength+1), f, postOpts{})
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "too long") {
		t.Errorf("long note = %d", rr.Code)
	}

	secretNote := "the key is " + exampleKeyID + " fyi"
	rr = e.post("p1", "approve", secretNote, f, postOpts{})
	body := rr.Body.String()
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("credential note = %d, want 400", rr.Code)
	}
	if !strings.Contains(body, "aws-access-key-id") || !strings.Contains(body, "AKIA************MPLE") {
		t.Errorf("response lacks the rule id and masked excerpt:\n%s", body)
	}
	for _, leak := range []string{exampleKeyID, "the key is", "fyi"} {
		if strings.Contains(body, leak) {
			t.Errorf("response echoes the note (%q):\n%s", leak, body)
		}
	}
	if strings.Contains(e.logs.String(), exampleKeyID) {
		t.Error("the log holds the note")
	}
	if e.state("p1") != store.HeldPending || len(e.audit()) != 0 {
		t.Error("a refused note changed state or wrote the audit log")
	}
}

func TestDecidedHoldIs409(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.addHold("p1", demoRepo, "refs/heads/try/a", store.HeldPending, awsFinding())
	f := e.loadForm("p1")
	if rr := e.post("p1", "reject", "no thanks", f, postOpts{}); rr.Code != http.StatusSeeOther {
		t.Fatalf("first decision = %d", rr.Code)
	}
	for _, verb := range []string{"approve", "reject"} {
		if rr := e.post("p1", verb, "again", f, postOpts{}); rr.Code != http.StatusConflict {
			t.Errorf("second %s = %d, want 409", verb, rr.Code)
		}
	}
}

// fakeDecider returns a fixed error from both methods.
type fakeDecider struct{ err error }

func (d fakeDecider) Approve(context.Context, string, gateway.ReviewerIdentity, string, string) (gateway.ApproveResult, error) {
	return gateway.ApproveResult{}, d.err
}
func (d fakeDecider) Reject(context.Context, string, gateway.ReviewerIdentity, string, string) error {
	return d.err
}

func TestReviewerErrorsMapToStatuses(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		code       int
		wantText   string
		retryAfter bool
	}{
		{"resetting", gateway.ErrResetting, 503, "demo is resetting; try again in a minute", true},
		{"audit", gateway.ErrAuditUnavailable, 503, "audit log is unavailable", false},
		{"other", os.ErrPermission, 500, "could not be completed", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, envOpts{decider: func(*gateway.Reviewer) Decider { return fakeDecider{c.err} }})
			e.addHold("p1", demoRepo, "refs/heads/try/a", store.HeldPending, awsFinding())
			f := e.loadForm("p1")
			rr := e.post("p1", "approve", "a note that must not be logged", f, postOpts{})
			if rr.Code != c.code || !strings.Contains(rr.Body.String(), c.wantText) {
				t.Errorf("%s = %d %q", c.name, rr.Code, rr.Body)
			}
			if c.retryAfter {
				if n := strings.Count(rr.Body.String(), "try again in a minute"); n != 1 {
					t.Errorf("%q appears %d times, want once:\n%s", "try again in a minute", n, rr.Body)
				}
			}
			if (rr.Header().Get("Retry-After") != "") != c.retryAfter {
				t.Errorf("Retry-After = %q", rr.Header().Get("Retry-After"))
			}
			if strings.Contains(e.logs.String(), "must not be logged") || strings.Contains(rr.Body.String(), os.ErrPermission.Error()) {
				t.Error("the note or the raw error leaked")
			}
		})
	}
}

func TestDecisionRateLimitIsPerVisitor(t *testing.T) {
	e := newEnv(t, envOpts{decisions: 2})
	e.addHold("p1", demoRepo, "refs/heads/try/a", store.HeldPending, awsFinding())
	f := e.loadForm("p1")

	for i := 0; i < 2; i++ {
		if rr := e.post("p1", "approve", "", f, postOpts{}); rr.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d = %d, want 400 (counted, note empty)", i, rr.Code)
		}
	}
	rr := e.post("p1", "approve", "", f, postOpts{})
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("third attempt = %d Retry-After %q, want 429", rr.Code, rr.Header().Get("Retry-After"))
	}
	wantHeaders(t, rr, "429")
	// Another visitor is not affected.
	if rr := e.post("p1", "approve", "", f, postOpts{remoteAddr: "203.0.113.99:1"}); rr.Code != http.StatusBadRequest {
		t.Errorf("another visitor = %d, want 400", rr.Code)
	}
	// A reset forgets the limiter.
	e.h.Reset()
	f = e.loadForm("p1", f.cookie)
	if rr := e.post("p1", "approve", "", f, postOpts{}); rr.Code != http.StatusBadRequest {
		t.Errorf("after reset = %d, want 400", rr.Code)
	}
}

func TestGuardWithholdsAPageThatWouldHoldACredential(t *testing.T) {
	e := newEnv(t, envOpts{})
	leaky := awsFinding()
	leaky.Message = "found " + exampleKeyID + " in the file" // an unmasked slip
	e.addHold("bad1", demoRepo, "refs/heads/try/a", store.HeldPending, leaky)
	e.addHold("good1", demoRepo, "refs/heads/try/b", store.HeldPending, awsFinding())

	rr := e.get("/demo/holds/bad1")
	if rr.Code != http.StatusInternalServerError || strings.Contains(rr.Body.String(), exampleKeyID) ||
		!strings.Contains(rr.Body.String(), "withheld") {
		t.Fatalf("leaky page = %d:\n%s", rr.Code, rr.Body)
	}
	wantHeaders(t, rr, "withheld")
	logs := e.logs.String()
	if !strings.Contains(logs, "aws-access-key-id") || strings.Contains(logs, exampleKeyID) {
		t.Errorf("log should name the rule and never the match:\n%s", logs)
	}
	if rr := e.get("/demo/holds/good1"); rr.Code != http.StatusOK {
		t.Errorf("a clean hold = %d", rr.Code)
	}
}

func TestGuardSeesThroughHTMLEscaping(t *testing.T) {
	e := newEnv(t, envOpts{})
	leaky := awsFinding()
	// Escaping turns the quotes into &#34;, which would hide this assignment
	// from a line-based rule if the guard scanned the raw HTML.
	leaky.Message = `config password="hunter2hunter2hunter2"`
	e.addHold("bad1", demoRepo, "refs/heads/try/a", store.HeldPending, leaky)
	rr := e.get("/demo/holds/bad1")
	if rr.Code != http.StatusInternalServerError || strings.Contains(rr.Body.String(), "hunter2") {
		t.Fatalf("escaped credential got through: %d\n%s", rr.Code, rr.Body)
	}
}

func TestListDropsOnlyTheBadItem(t *testing.T) {
	// A demo repo whose own name looks like a credential makes its row bad.
	bad := "demo/" + exampleKeyID
	e := newEnv(t, envOpts{extraDemoRepos: []string{bad}})
	e.addHold("bad1", bad, "refs/heads/try/a", store.HeldPending, awsFinding())
	e.addHold("good1", demoRepo, "refs/heads/try/b", store.HeldPending, awsFinding())

	rr := e.get("/demo/holds")
	body := rr.Body.String()
	if rr.Code != http.StatusOK {
		t.Fatalf("list = %d, want 200 with the one row dropped:\n%s", rr.Code, body)
	}
	if strings.Contains(body, exampleKeyID) || !strings.Contains(body, "good1") || !strings.Contains(body, "withheld") {
		t.Errorf("list should show good1 and a withheld marker only:\n%s", body)
	}
}

// TestPagesForbidProxyTransforms: the demo runs behind Cloudflare, whose Email
// Address Obfuscation rewrote "user.email=visitor@example.invalid" in the
// landing page's command blocks into an <a class="__cf_email__"> link. Its
// decoder script then fails under the landing CSP, so copied commands read
// "user.email=[email protected]" and git rejects them. Cloudflare skips
// obfuscation for responses with Cache-Control: no-transform.
func TestPagesForbidProxyTransforms(t *testing.T) {
	hasToken := func(rr *httptest.ResponseRecorder, tok string) bool {
		for _, v := range rr.Header().Values("Cache-Control") {
			for _, p := range strings.Split(v, ",") {
				if strings.EqualFold(strings.TrimSpace(p), tok) {
					return true
				}
			}
		}
		return false
	}
	e := newEnv(t, envOpts{})
	for _, p := range []string{"/", "/demo/holds", "/nothing"} {
		rr := e.get(p)
		if !hasToken(rr, "no-transform") {
			t.Errorf("GET %s: Cache-Control = %q, want the no-transform token", p, rr.Header().Get("Cache-Control"))
		}
	}
	body := e.get("/").Body.String()
	if !strings.Contains(body, "user.email=visitor@example.invalid") {
		t.Errorf("landing page lacks the plain text user.email=visitor@example.invalid")
	}
	if strings.Contains(body, "__cf_email__") || strings.Contains(body, "[email&#160;protected]") {
		t.Errorf("landing page body is already obfuscated")
	}
}
