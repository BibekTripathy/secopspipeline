package web

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

const wantLandingCSP = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'"

const wantDefaultCSP = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

func TestLandingCSPIsExactAndOthersStayStrict(t *testing.T) {
	e := newEnv(t, envOpts{withFeed: true})
	e.addHold("p1", demoRepo, "refs/heads/try/a", store.HeldPending, awsFinding())

	if got := e.get("/").Header().Get("Content-Security-Policy"); got != wantLandingCSP {
		t.Errorf("GET / CSP = %q\nwant %q", got, wantLandingCSP)
	}
	for _, p := range []string{"/demo/holds", "/demo/holds/p1", "/demo/upstream", "/demo/audit", "/static/demo.css", "/static/feed.js", "/nothing-here"} {
		rr := e.get(p)
		got := rr.Header().Get("Content-Security-Policy")
		if got != wantDefaultCSP {
			t.Errorf("%s CSP = %q, want the strict default", p, got)
		}
		if strings.Contains(got, "script-src") || strings.Contains(got, "connect-src") {
			t.Errorf("%s CSP has script-src or connect-src: %q", p, got)
		}
	}
	ts := feedServer(t, e)
	resp, err := http.Get(ts.URL + "/demo/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("Content-Security-Policy"); got != wantDefaultCSP {
		t.Errorf("/demo/events CSP = %q, want the strict default", got)
	}
}

func TestFeedScriptServed(t *testing.T) {
	e := newEnv(t, envOpts{})
	rr := e.get("/static/feed.js")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /static/feed.js = %d", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); ct != "text/javascript; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	if rr.Header().Get("Content-Length") == "" {
		t.Error("no Content-Length")
	}
	wantHeaders(t, rr, "feed.js")
	if rr.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("no nosniff")
	}
	if rr.Body.String() != string(feedJS) || len(feedJS) == 0 {
		t.Error("served body differs from the embedded file")
	}
	if len(feedJS) > 6<<10 {
		t.Errorf("feed.js is %d bytes, want < 6 KiB", len(feedJS))
	}
}

func TestTemplateHygiene(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.addHold("p1", demoRepo, "refs/heads/try/a", store.HeldPending, awsFinding())
	e.seedAudit(3)
	onAttr := regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	pages := map[string]int{"/": 1, "/demo/holds": 0, "/demo/holds/p1": 0, "/demo/upstream": 0, "/demo/audit": 0, "/missing-page": 0}
	for p, wantScripts := range pages {
		rr := e.get(p)
		body := rr.Body.String()
		low := strings.ToLower(body)
		if n := strings.Count(low, "<script"); n != wantScripts {
			t.Errorf("%s: %d script tags, want %d", p, n, wantScripts)
		}
		if wantScripts == 1 {
			if !strings.Contains(body, `<script src="/static/feed.js" defer></script>`) {
				t.Errorf("%s: the script is not the plain same-origin /static/feed.js", p)
			}
		}
		if onAttr.MatchString(body) {
			t.Errorf("%s: has an on*= attribute", p)
		}
		if strings.Contains(low, "javascript:") {
			t.Errorf("%s: has a javascript: URL", p)
		}
		if regexp.MustCompile(`(?i)\sstyle\s*=`).MatchString(body) {
			t.Errorf("%s: has a style= attribute", p)
		}
	}
	// A message page: the error page of a refused decision POST.
	rr := e.do(httptest.NewRequest(http.MethodPost, "/demo/holds/p1/approve", strings.NewReader("")))
	low := strings.ToLower(rr.Body.String())
	if strings.Contains(low, "<script") || strings.Contains(low, "javascript:") {
		t.Errorf("message page has a script: %s", rr.Body)
	}
}

func TestFeedScriptStaticChecks(t *testing.T) {
	js := string(feedJS)
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "http:", "https:", "localStorage", "XMLHttpRequest", "fetch("} {
		if strings.Contains(js, bad) {
			t.Errorf("feed.js contains %q", bad)
		}
	}
	if regexp.MustCompile(`(?:setTimeout|setInterval)\s*\(\s*["'` + "`" + `]`).MatchString(js) {
		t.Error("feed.js uses a string form of setTimeout/setInterval")
	}
	if regexp.MustCompile(`["'` + "`" + `]//[^"'` + "`" + `]`).MatchString(js) {
		t.Error("feed.js has a protocol-relative URL")
	}
	// The only URL in the file is the same-origin event stream.
	if got := regexp.MustCompile(`["'](/[A-Za-z0-9_./-]+)["']`).FindAllStringSubmatch(js, -1); len(got) != 1 || got[0][1] != "/demo/events" {
		t.Errorf("feed.js URLs = %v, want only /demo/events", got)
	}
	if !strings.Contains(js, "'use strict'") || !strings.Contains(js, "new EventSource('/demo/events')") {
		t.Error("feed.js lacks 'use strict' or the EventSource")
	}
	if !strings.Contains(js, "textContent") || !strings.Contains(js, "createElement") {
		t.Error("feed.js must build items with createElement and textContent")
	}
}

func TestFeedCSSHonoursReducedMotion(t *testing.T) {
	css := string(demoCSS)
	i := strings.Index(css, "@media (prefers-reduced-motion: reduce)")
	if i < 0 || !strings.Contains(css[i:], "animation: none") {
		t.Error("demo.css must disable the feed animation under prefers-reduced-motion")
	}
	for _, c := range []string{"feed-released", "feed-blocked", "feed-held", "feed-approved", "feed-rejected", "feed-expired"} {
		if !strings.Contains(css, "."+c) {
			t.Errorf("demo.css has no .%s", c)
		}
	}
}

var labelPairRe = regexp.MustCompile(`<dt>([^<]*)</dt><dd>([^<]*)</dd>`)

func TestRuleLabelMap(t *testing.T) {
	e := newEnv(t, envOpts{})
	body := e.get("/").Body.String()
	if !strings.Contains(body, `<dl id="rule-labels" hidden>`) {
		t.Fatal("no hidden rule-labels list")
	}
	got := map[string]string{}
	for _, m := range labelPairRe.FindAllStringSubmatch(body, -1) {
		got[m[1]] = m[2]
	}
	for _, r := range secrets.DefaultRules {
		// html/template escapes the text; compare after the same escaping.
		if g, ok := got[r.ID]; !ok || g == "" || unescape(g) != r.Description {
			t.Errorf("label map: %q = %q, want the rule's description %q", r.ID, g, r.Description)
		}
	}
	for _, id := range []string{"commit-unsigned", "docker-user-root", "k8s-privileged-container"} {
		if got[id] == "" {
			t.Errorf("label map lacks %q", id)
		}
	}
	// The map is static text; the landing page is outside the response guard,
	// so no label may look like a credential.
	rs := gateway.NewResponseScanner()
	for id, label := range got {
		if ids := rs.Rules([]byte(unescape(id) + " = " + unescape(label))); len(ids) > 0 {
			t.Errorf("label %q matches secrets rules %v", id, ids)
		}
	}
	dl := body[strings.Index(body, `<dl id="rule-labels"`):]
	dl = dl[:strings.Index(dl, "</dl>")]
	if ids := rs.Rules([]byte(unescape(dl))); len(ids) > 0 {
		t.Errorf("the rendered label map matches secrets rules %v", ids)
	}
}

func unescape(s string) string {
	return strings.NewReplacer("&#39;", "'", "&#34;", `"`, "&amp;", "&", "&lt;", "<", "&gt;", ">").Replace(s)
}

func TestFeedClientRetryAttribute(t *testing.T) {
	if body := newEnv(t, envOpts{}).get("/").Body.String(); strings.Contains(body, "data-retry-ms") {
		t.Errorf("the landing page sets data-retry-ms by default:\n%s", body)
	}
	body := newEnv(t, envOpts{clientRetry: 1500 * time.Millisecond}).get("/").Body.String()
	if !strings.Contains(body, `<ol id="feed" aria-live="polite" data-retry-ms="1500">`) {
		t.Errorf("the feed list does not carry data-retry-ms=\"1500\":\n%s", body)
	}
	// Only the landing page has a feed.
	if strings.Contains(newEnv(t, envOpts{clientRetry: time.Second}).get("/demo/holds").Body.String(), "data-retry-ms") {
		t.Error("/demo/holds carries data-retry-ms")
	}
}

func TestFeedScriptRetriesAFailedStream(t *testing.T) {
	js := string(feedJS)
	for _, want := range []string{"EventSource.CLOSED", "cur.close()", "data-retry-ms", "30000", "setTimeout(connect, delay)", "function connect()"} {
		if !strings.Contains(js, want) {
			t.Errorf("feed.js lacks %q", want)
		}
	}
	if n := strings.Count(js, "setTimeout("); n != 1 {
		t.Errorf("feed.js has %d setTimeout calls, want the one retry timer", n)
	}
	if n := strings.Count(js, "new EventSource("); n != 1 {
		t.Errorf("feed.js has %d EventSource constructions, want one (inside connect)", n)
	}
}
