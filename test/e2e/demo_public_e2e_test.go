package e2e

// The public demo on the real binary: `gateway serve` in demo mode with the
// SHIPPED demo policy (deploy/demo/policy.yaml), anonymous pushes, and the
// public pages, all reached the way production reaches them, through TLS. The
// public POST handlers demand an https Origin and the CSRF cookie is Secure, so
// a TLS reverse proxy (tlsProxy) fronts serve's public listener and
// demo.public_url is its origin. The proxy stands in for Cloudflare: serve
// trusts it (server.trusted_proxies) and reads the visitor address from the
// CF-Connecting-IP header the proxy sets.
//
// Covered here: A a secret key is blocked; B a key id is held, decided on the
// public page and released; C forged posts are refused; D the audit chain
// verifies; E "demo is full"; F `gateway demo reset` from another process;
// G normal mode serves none of it. G's anonymous-push-is-401 half already has
// TestNormalModeAnonymousPushIs401 in demo_anon_test.go.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// AWS's documented example credentials (the AWS documentation's own values).
const (
	awsExampleKeyID  = "AKIAIOSFODNN7EXAMPLE"
	awsExampleSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

// ---- the TLS proxy -------------------------------------------------------------

// tlsProxy is an HTTPS reverse proxy in front of a gateway's public listener.
// For each request it sets CF-Connecting-IP to the visitor named by the
// request's X-Test-Visitor header (or defaultVisitor), so one test can play
// several visitors, and strips anything else a client sent for that.
type tlsProxy struct {
	srv *httptest.Server
	// URL is the proxy's origin, e.g. https://127.0.0.1:41233.
	URL string
}

const defaultVisitor = "203.0.113.10"

func newTLSProxy(t *testing.T, upstreamAddr string) *tlsProxy {
	t.Helper()
	target, err := url.Parse("http://" + upstreamAddr)
	if err != nil {
		t.Fatal(err)
	}
	rp := &httputil.ReverseProxy{
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			v := pr.In.Header.Get("X-Test-Visitor")
			if v == "" {
				v = defaultVisitor
			}
			pr.Out.Header.Del("X-Test-Visitor")
			pr.Out.Header.Del("X-Forwarded-For")
			pr.Out.Header.Set("CF-Connecting-IP", v)
		},
	}
	// Buffer the request body before proxying. With FlushInterval -1 the proxy
	// flushes the response headers as soon as they arrive; the server then closes
	// the request body, and the Transport's final read of a Content-Length body
	// can land after that close and fail, which drops the upstream connection
	// mid-response ("unexpected EOF" at the client). Reading the body up front
	// means the Transport never touches a body the server has already closed.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			b, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read request body: "+err.Error(), http.StatusBadGateway)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(b))
			r.ContentLength = int64(len(b))
		}
		rp.ServeHTTP(w, r)
	})
	srv := httptest.NewUnstartedServer(handler)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &tlsProxy{srv: srv, URL: srv.URL}
}

// visitorSeq makes distinct documentation-range addresses (RFC 5737).
var visitorSeq atomic.Int32

func newVisitorIP() string { return fmt.Sprintf("198.51.100.%d", 1+visitorSeq.Add(1)%250) }

// visitor is one anonymous person at a browser: a cookie jar and an address.
type visitor struct {
	t      *testing.T
	p      *tlsProxy
	IP     string
	client *http.Client
}

func (p *tlsProxy) newVisitor(t *testing.T) *visitor {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := p.srv.Client()
	hc := &http.Client{
		Transport: c.Transport,
		Jar:       jar,
		Timeout:   30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &visitor{t: t, p: p, IP: newVisitorIP(), client: hc}
}

type pageResp struct {
	Status int
	Header http.Header
	Body   string
}

func (v *visitor) do(method, path string, form url.Values, hdr map[string]string) pageResp {
	v.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, v.p.URL+path, body)
	if err != nil {
		v.t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("X-Test-Visitor", v.IP)
	for k, val := range hdr {
		req.Header.Set(k, val)
	}
	resp, err := v.client.Do(req)
	if err != nil {
		v.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		v.t.Fatal(err)
	}
	return pageResp{Status: resp.StatusCode, Header: resp.Header, Body: string(b)}
}

func (v *visitor) get(path string) pageResp { v.t.Helper(); return v.do("GET", path, nil, nil) }

// get200 is a GET that must answer 200 with a CSP header.
func (v *visitor) get200(path string) string {
	v.t.Helper()
	r := v.get(path)
	if r.Status != http.StatusOK {
		v.t.Fatalf("GET %s = %d\n%s", path, r.Status, r.Body)
	}
	if r.Header.Get("Content-Security-Policy") == "" {
		v.t.Errorf("GET %s has no Content-Security-Policy header", path)
	}
	return r.Body
}

var (
	holdLinkRe = regexp.MustCompile(`href="/demo/holds/([^"/]+)"`)
	csrfRe     = regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`)
)

// holdIDs lists the hold ids linked from the list page, in page order.
func holdIDs(page string) []string {
	var ids []string
	seen := map[string]bool{}
	for _, m := range holdLinkRe.FindAllStringSubmatch(page, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			ids = append(ids, m[1])
		}
	}
	return ids
}

// newHoldID is the id on the list page that is not in before.
func newHoldID(t *testing.T, page string, before []string) string {
	t.Helper()
	known := map[string]bool{}
	for _, id := range before {
		known[id] = true
	}
	var fresh []string
	for _, id := range holdIDs(page) {
		if !known[id] {
			fresh = append(fresh, id)
		}
	}
	if len(fresh) != 1 {
		t.Fatalf("want exactly one new hold on /demo/holds, got %v (page:\n%s)", fresh, page)
	}
	return fresh[0]
}

// csrfOf returns the CSRF hidden-field value of a hold page (the cookie came
// with the same response, in the visitor's jar).
func csrfOf(t *testing.T, page string) string {
	t.Helper()
	m := csrfRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no CSRF field in the hold page:\n%s", page)
	}
	return m[1]
}

// ---- anonymous git over the proxy --------------------------------------------------

// demoWork is a work tree with one commit.
func demoWork(t *testing.T, f *ServeFixture, name, author, email, message string, files map[string]string) string {
	t.Helper()
	work := filepath.Join(f.Dir, "w-"+name)
	run(t, f.Dir, "git", "init", "--quiet", "--initial-branch=main", work)
	run(t, work, "git", "config", "user.email", email)
	run(t, work, "git", "config", "user.name", author)
	run(t, work, "git", "config", "commit.gpgsign", "false")
	for p, content := range files {
		writeFile(t, filepath.Join(work, p), content)
	}
	run(t, work, "git", "add", "-A")
	msg := filepath.Join(f.Dir, "msg-"+name)
	writeFile(t, msg, message+"\n")
	run(t, work, "git", "commit", "--quiet", "-F", msg)
	return work
}

// proxyPush pushes HEAD to refs/heads/<branch> of the demo repo through the TLS
// proxy with no credentials, as visitor v. The self-signed certificate is
// accepted for this one command only.
func proxyPush(f *ServeFixture, v *visitor, work, branch string) (string, error) {
	cmd := exec.Command("git", "-c", "http.sslVerify=false", "-c", "http.extraHeader=X-Test-Visitor: "+v.IP,
		"push", fmt.Sprintf("%s/%s.git", f.Proxy.URL, demoRepoNm), "HEAD:refs/heads/"+branch)
	cmd.Dir = work
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

type auditFull struct {
	Verdict string   `json:"verdict"`
	Actor   string   `json:"actor"`
	Ref     string   `json:"ref"`
	Reasons []string `json:"reasons"`
}

func auditFullRows(t *testing.T, f *ServeFixture) []auditFull {
	t.Helper()
	var rows []auditFull
	for _, line := range strings.Split(strings.TrimSpace(readFile(t, f.AuditPath())), "\n") {
		var r auditFull
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("audit line: %v", err)
		}
		rows = append(rows, r)
	}
	return rows
}

// upstreamRefs lists the branch refs of the demo upstream bare repo.
func upstreamRefs(t *testing.T, f *ServeFixture) string {
	t.Helper()
	out, err := exec.Command("git", "-C", f.UpstreamPath, "for-each-ref", "--format=%(refname)").Output()
	if err != nil {
		t.Fatalf("for-each-ref: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func assertNoForbidden(t *testing.T, fb forbidden, where, text string) {
	t.Helper()
	for _, l := range fb.find(where, text) {
		t.Errorf("LEAK: %s", l)
	}
}

// ---- the tests -------------------------------------------------------------------------

func TestDemoPublicEndToEnd(t *testing.T) {
	f := newDemoServeFixtureWith(t, demoServeOptions{ShippedPolicy: true, TLSProxy: true})
	v := f.Proxy.newVisitor(t)

	noteSecret := corpusSpec(t, "github-token-ghp")
	fb := forbidden{specs: []secretSpec{noteSecret}}
	f.Plant(noteSecret.Raw)

	keyMasked := secrets.Redact(awsExampleKeyID)
	var heldID string
	var approvedHead string

	t.Run("A_secret_key_is_blocked", func(t *testing.T) {
		work := demoWork(t, f, "a", "Pat Visitor", "pat@example.com", "add aws config",
			map[string]string{"aws.cfg": "aws_secret_access_key = " + awsExampleSecret + "\n"})
		out, err := proxyPush(f, v, work, "try/aws-secret")
		if err == nil {
			t.Fatalf("a push of AWS's example secret key was not refused:\n%s", out)
		}
		if !strings.Contains(strings.ToLower(out), "block") {
			t.Errorf("git's stderr does not say the push was blocked:\n%s", out)
		}
		if strings.Contains(out, awsExampleSecret) {
			t.Errorf("git's output echoes the raw secret key:\n%s", out)
		}
		if f.UpstreamRev("refs/heads/try/aws-secret") != "" {
			t.Error("the blocked ref reached the upstream")
		}
		if refs := upstreamRefs(t, f); refs != "" {
			t.Errorf("upstream has refs after a blocked push: %s", refs)
		}
		if up := v.get200("/demo/upstream"); strings.Contains(up, "aws-secret") {
			t.Errorf("/demo/upstream lists the blocked branch:\n%s", up)
		}
		var blocks int
		for _, r := range auditFullRows(t, f) {
			if r.Verdict == "block" {
				blocks++
				if !visitorActor.MatchString(r.Actor) || !strings.Contains(r.Ref, "try/aws-secret") {
					t.Errorf("block entry = %+v, want actor demo-visitor:<16 hex> and ref try/aws-secret", r)
				}
			}
		}
		if blocks != 1 {
			t.Errorf("want exactly one block entry, got %d: %+v", blocks, auditFullRows(t, f))
		}
	})

	t.Run("B_key_id_is_held_then_approved_on_the_public_page", func(t *testing.T) {
		before := holdIDs(v.get200("/demo/holds"))
		work := demoWork(t, f, "b", "Pat Visitor", "pat@example.com", "rotate key "+awsExampleKeyID,
			map[string]string{"aws.cfg": "aws_access_key_id = " + awsExampleKeyID + "\n"})
		approvedHead = strings.TrimSpace(run(t, work, "git", "rev-parse", "HEAD"))
		out, err := proxyPush(f, v, work, "try/aws-key")
		if err == nil {
			t.Fatalf("a push of AWS's example key id was not held:\n%s", out)
		}
		if f.UpstreamRev("refs/heads/try/aws-key") != "" {
			t.Fatal("the held push reached the upstream")
		}

		list := v.get200("/demo/holds")
		heldID = newHoldID(t, list, before)
		if !strings.Contains(list, "try/aws-key") {
			t.Errorf("/demo/holds does not list try/aws-key:\n%s", list)
		}
		page := v.get200("/demo/holds/" + heldID)
		if !strings.Contains(page, keyMasked) {
			t.Errorf("the hold page does not show the masked excerpt %q:\n%s", keyMasked, page)
		}
		if strings.Contains(page, awsExampleKeyID) {
			t.Errorf("the hold page shows the raw key id:\n%s", page)
		}
		for _, form := range []string{"/demo/holds/" + heldID + "/approve", "/demo/holds/" + heldID + "/reject"} {
			if !strings.Contains(page, `action="`+form+`"`) {
				t.Errorf("the hold page has no form posting to %s", form)
			}
		}
		field := csrfOf(t, page)
		post := func(note string) pageResp {
			return v.do("POST", "/demo/holds/"+heldID+"/approve",
				url.Values{"csrf": {field}, "note": {note}}, map[string]string{"Origin": f.Proxy.URL})
		}

		if r := post(""); r.Status != http.StatusBadRequest {
			t.Errorf("approve with an empty note = %d, want 400\n%s", r.Status, r.Body)
		}
		r := post("the key is " + noteSecret.Raw)
		if r.Status != http.StatusBadRequest {
			t.Errorf("approve with a secret in the note = %d, want 400\n%s", r.Status, r.Body)
		}
		if !strings.Contains(r.Body, noteSecret.Masked) {
			t.Errorf("the refusal does not show the masked excerpt %q:\n%s", noteSecret.Masked, r.Body)
		}
		assertNoForbidden(t, fb, "the refused approve response", r.Body)
		if r.Header.Get("Content-Security-Policy") == "" {
			t.Error("the refusal has no CSP header")
		}

		r = post("reviewed: AWS's documented example key, safe to release")
		if r.Status != http.StatusSeeOther {
			t.Fatalf("approve with a clean note = %d, want 303\n%s\n%s", r.Status, r.Body, f.Logs())
		}
		if loc := r.Header.Get("Location"); loc != "/demo/holds/"+heldID {
			t.Errorf("redirect to %q", loc)
		}
		f.WaitUpstreamRev(t, "refs/heads/try/aws-key", approvedHead, 20*time.Second)

		up := v.get200("/demo/upstream")
		for _, want := range []string{"try/aws-key", "PV", "rotate key"} {
			if !strings.Contains(up, want) {
				t.Errorf("/demo/upstream lacks %q:\n%s", want, up)
			}
		}
		for _, bad := range []string{awsExampleKeyID, "pat@example.com", "Pat Visitor"} {
			if strings.Contains(up, bad) {
				t.Errorf("/demo/upstream shows %q:\n%s", bad, up)
			}
		}
		if !strings.Contains(up, keyMasked) {
			t.Errorf("/demo/upstream does not show the masked subject (%q):\n%s", keyMasked, up)
		}

		var decided int
		for _, e := range auditFullRows(t, f) {
			for _, reason := range e.Reasons {
				if reason == "via: public demo page" {
					decided++
					if !visitorActor.MatchString(e.Actor) {
						t.Errorf("decision actor = %q, want demo-visitor:<16 hex>", e.Actor)
					}
					if !strings.Contains(strings.Join(e.Reasons, "\n"), "note: reviewed:") {
						t.Errorf("decision entry lacks the note: %+v", e)
					}
				}
			}
		}
		if decided != 1 {
			t.Errorf("want exactly one decision entry via the public demo page, got %d: %+v", decided, auditFullRows(t, f))
		}
	})

	t.Run("C_forged_posts_are_refused", func(t *testing.T) {
		before := holdIDs(v.get200("/demo/holds"))
		work := demoWork(t, f, "c", "Pat Visitor", "pat@example.com", "another key",
			map[string]string{"aws.cfg": "aws_access_key_id = " + awsExampleKeyID + "\n"})
		if out, err := proxyPush(f, v, work, "try/forge"); err == nil {
			t.Fatalf("second held push was not held:\n%s", out)
		}
		id := newHoldID(t, v.get200("/demo/holds"), before)
		page := v.get200("/demo/holds/" + id)
		field := csrfOf(t, page)
		path := "/demo/holds/" + id + "/approve"
		good := url.Values{"csrf": {field}, "note": {"a perfectly good note"}}
		stranger := f.Proxy.newVisitor(t) // no cookie at all

		cases := []struct {
			name string
			do   func() pageResp
		}{
			{"no Origin", func() pageResp { return v.do("POST", path, good, nil) }},
			{"Origin: null", func() pageResp {
				return v.do("POST", path, good, map[string]string{"Origin": "null"})
			}},
			{"foreign Origin", func() pageResp {
				return v.do("POST", path, good, map[string]string{"Origin": "https://evil.example"})
			}},
			{"missing CSRF field", func() pageResp {
				return v.do("POST", path, url.Values{"note": {"a perfectly good note"}}, map[string]string{"Origin": f.Proxy.URL})
			}},
			{"wrong CSRF field", func() pageResp {
				return v.do("POST", path, url.Values{"csrf": {strings.Repeat("0", len(field))}, "note": {"a perfectly good note"}},
					map[string]string{"Origin": f.Proxy.URL})
			}},
			{"right field, no cookie", func() pageResp {
				return stranger.do("POST", path, good, map[string]string{"Origin": f.Proxy.URL})
			}},
			{"reject, no Origin", func() pageResp {
				return v.do("POST", "/demo/holds/"+id+"/reject", good, nil)
			}},
		}
		for _, c := range cases {
			if r := c.do(); r.Status != http.StatusForbidden {
				t.Errorf("%s: status %d, want 403\n%s", c.name, r.Status, r.Body)
			}
		}
		// None of it decided anything.
		if again := v.get200("/demo/holds/" + id); !strings.Contains(again, `action="`+path+`"`) {
			t.Error("the forged posts changed the hold")
		}
		if got := f.UpstreamRev("refs/heads/try/forge"); got != "" {
			t.Errorf("a forged post released the push: %s", got)
		}
	})

	t.Run("D_audit_verifies", func(t *testing.T) {
		f.cli(t, "audit", "-verify")
		// Nothing the visitors typed or the scanner saw is in the logs or the
		// audit file in full.
		fb2 := forbidden{specs: []secretSpec{noteSecret}}
		checkOutputs(t, f, fb2, false)
		for _, raw := range []string{awsExampleSecret, awsExampleKeyID} {
			if strings.Contains(f.Logs(), raw) || strings.Contains(readFile(t, f.AuditPath()), raw) {
				t.Errorf("the raw example credential %s... is in serve's logs or the audit file", raw[:6])
			}
		}
	})
}

// With one held push allowed, the next push of any kind is refused.
func TestDemoPublicFull(t *testing.T) {
	f := newDemoServeFixtureWith(t, demoServeOptions{
		ShippedPolicy: true, TLSProxy: true,
		DemoExtra: "  caps:\n    max_held_pushes: 1\n",
	})
	v := f.Proxy.newVisitor(t)

	held := demoWork(t, f, "held", "Pat Visitor", "pat@example.com", "a key",
		map[string]string{"aws.cfg": "aws_access_key_id = " + awsExampleKeyID + "\n"})
	if out, err := proxyPush(f, v, held, "try/one"); err == nil {
		t.Fatalf("the first push was not held:\n%s", out)
	}

	clean := demoWork(t, f, "clean", "Pat Visitor", "pat@example.com", "just text",
		map[string]string{"hello.txt": "hello\n"})
	out, err := proxyPush(f, v, clean, "try/two")
	if err == nil {
		t.Fatalf("a clean push was accepted while the demo is full:\n%s", out)
	}
	if !strings.Contains(out, "demo is full, next reset at") {
		t.Errorf("git's output does not say the demo is full:\n%s", out)
	}
	if f.UpstreamRev("refs/heads/try/two") != "" {
		t.Error("the refused push reached the upstream")
	}
}

// `gateway demo reset` as a separate process, while serve runs.
func TestDemoPublicResetFromAnotherProcess(t *testing.T) {
	f := newDemoServeFixtureWith(t, demoServeOptions{ShippedPolicy: true, TLSProxy: true})
	v := f.Proxy.newVisitor(t)

	held := demoWork(t, f, "held", "Pat Visitor", "pat@example.com", "a key",
		map[string]string{"aws.cfg": "aws_access_key_id = " + awsExampleKeyID + "\n"})
	if out, err := proxyPush(f, v, held, "try/held"); err == nil {
		t.Fatalf("push was not held:\n%s", out)
	}
	clean := demoWork(t, f, "clean", "Pat Visitor", "pat@example.com", "just text",
		map[string]string{"hello.txt": "hello\n"})
	cleanHead := strings.TrimSpace(run(t, clean, "git", "rev-parse", "HEAD"))
	if out, err := proxyPush(f, v, clean, "try/clean"); err != nil {
		t.Fatalf("clean push failed: %v\n%s", err, out)
	}
	f.WaitUpstreamRev(t, "refs/heads/try/clean", cleanHead, 20*time.Second)
	if n := len(holdIDs(v.get200("/demo/holds"))); n != 1 {
		t.Fatalf("want 1 hold before the reset, got %d", n)
	}
	if !strings.Contains(v.get200("/demo/upstream"), "try/clean") {
		t.Fatal("/demo/upstream does not list try/clean before the reset")
	}

	if out := f.cli(t, "demo", "reset"); !strings.Contains(out, "demo reset complete") {
		t.Fatalf("unexpected reset output:\n%s", out)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(f.Logs(), "demo reset observed") {
		if time.Now().After(deadline) {
			t.Fatalf("serve never observed the reset:\n%s", f.Logs())
		}
		time.Sleep(50 * time.Millisecond)
	}

	if ids := holdIDs(v.get200("/demo/holds")); len(ids) != 0 {
		t.Errorf("/demo/holds still lists %v after the reset", ids)
	}
	if up := v.get200("/demo/upstream"); !strings.Contains(up, "nothing has reached the upstream yet") || strings.Contains(up, "try/clean") {
		t.Errorf("/demo/upstream after the reset:\n%s", up)
	}
	if refs := upstreamRefs(t, f); refs != "" {
		t.Errorf("upstream bare repo still has refs after the reset: %s", refs)
	}
	if got := f.auditVerdicts(t); strings.Join(got, ",") != "demo-reset" {
		t.Errorf("audit after the reset = %v, want exactly [demo-reset]", got)
	}
	f.cli(t, "audit", "-verify")

	// And the demo works again, for the same visitor.
	again := demoWork(t, f, "again", "Pat Visitor", "pat@example.com", "after the reset",
		map[string]string{"again.txt": "again\n"})
	againHead := strings.TrimSpace(run(t, again, "git", "rev-parse", "HEAD"))
	if out, err := proxyPush(f, v, again, "try/again"); err != nil {
		t.Fatalf("push after the reset failed: %v\n%s\n%s", err, out, f.Logs())
	}
	f.WaitUpstreamRev(t, "refs/heads/try/again", againHead, 20*time.Second)
}

// Without demo mode the public listener serves git and nothing else.
func TestNormalModePublicPagesAre404(t *testing.T) {
	f := newServeFixture(t)
	for _, path := range []string{"/", "/demo/holds", "/demo/upstream", "/metrics"} {
		resp, err := http.Get("http://" + f.GitAddr + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s on the public listener = %d, want 404\n%s", path, resp.StatusCode, bytes.TrimSpace(body))
		}
	}
	// The anonymous push -> 401 half is TestNormalModeAnonymousPushIs401.
}
