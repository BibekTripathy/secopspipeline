package main

import (
	"bufio"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/transport/githttp"
)

func publicGET(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.RemoteAddr = "198.51.100.7:1"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	return rr
}

func TestNormalModePublicListenerServesNoPages(t *testing.T) {
	var rt *demoRuntime // nil in normal mode
	srv := &githttp.Server{Repos: func(string) bool { return false }}
	if err := rt.mountPublic(srv, nil, nil); err != nil {
		t.Fatal(err)
	}
	if srv.Public != nil {
		t.Fatal("normal mode set a Public handler")
	}
	for _, p := range []string{"/", "/demo/holds", "/demo/upstream", "/demo/events", "/demo/audit", "/metrics", "/static/demo.css"} {
		if rr := publicGET(t, srv, p); rr.Code != http.StatusNotFound {
			t.Errorf("normal mode GET %s = %d, want 404", p, rr.Code)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/demo/audit/tamper", strings.NewReader("seq=1"))
	r.RemoteAddr = "198.51.100.7:1"
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, r)
	if rr.Code != http.StatusNotFound {
		t.Errorf("normal mode POST /demo/audit/tamper = %d, want 404", rr.Code)
	}
}

func TestDemoModePublicListenerServesOnlyTheDemoPages(t *testing.T) {
	ctx := context.Background()
	rt, db, _ := demoRT(t)
	if err := rt.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	srv := &githttp.Server{Repos: func(name string) bool { _, ok := rt.cfg.Repos[name]; return ok }}
	if err := rt.mountPublic(srv, &gateway.Reviewer{Config: rt.cfg, DB: db}, nil); err != nil {
		t.Fatal(err)
	}
	h, _, err := clientIPHandlersAnon(rt.cfg, rt.Anonymiser(), srv, nil)
	if err != nil {
		t.Fatal(err)
	}

	rr := publicGET(t, h, "/")
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Public demo.") {
		t.Fatalf("demo mode GET / = %d", rr.Code)
	}
	for _, p := range []string{"/demo/holds", "/demo/upstream", "/demo/audit"} {
		if rr := publicGET(t, h, p); rr.Code != http.StatusOK {
			t.Errorf("demo mode GET %s = %d, want 200", p, rr.Code)
		}
	}
	for _, p := range []string{"/metrics", "/healthz", "/readyz", "/api/overview", "/api/holds", "/dashboard/", "/api/session", "/api/tokens"} {
		if rr := publicGET(t, h, p); rr.Code != http.StatusNotFound {
			t.Errorf("demo mode GET %s = %d, want 404", p, rr.Code)
		}
	}
	// A visitor's address is not in the page it was served.
	if strings.Contains(rr.Body.String(), "198.51.100.7") {
		t.Error("the landing page carries the visitor's address")
	}
}

// The live feed goes through every layer production puts in front of it (the
// client-address resolver, githttp.Server, the demo pages) and must still
// flush per write; closing the feed then ends the stream.
func TestDemoModeServesTheLiveFeedAndCloseEndsIt(t *testing.T) {
	ctx := context.Background()
	rt, db, _ := demoRT(t)
	if err := rt.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	srv := &githttp.Server{Repos: func(name string) bool { _, ok := rt.cfg.Repos[name]; return ok }}
	if err := rt.mountPublic(srv, &gateway.Reviewer{Config: rt.cfg, DB: db}, nil); err != nil {
		t.Fatal(err)
	}
	h, _, err := clientIPHandlersAnon(rt.cfg, rt.Anonymiser(), srv, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/demo/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("GET /demo/events = %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	br := bufio.NewReader(resp.Body)
	line := make(chan string, 1)
	go func() { l, _ := br.ReadString('\n'); line <- l }()
	select {
	case l := <-line:
		if l != "retry: 5000\n" {
			t.Fatalf("first line = %q", l)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no first line: the response is not flushed through the wrappers")
	}

	rt.CloseFeed()
	ended := make(chan struct{})
	go func() {
		for {
			if _, err := br.ReadString('\n'); err != nil {
				close(ended)
				return
			}
		}
	}()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream outlived CloseFeed")
	}
}

// The audit pages exist on the public listener in demo mode only, and the
// admin listener's routes know nothing of them. The anchors the page shows are
// the ones the recording sink was given, and a failed publish is not shown.
func TestDemoModeServesTheAuditPageWithThePublishedAnchors(t *testing.T) {
	ctx := context.Background()
	rt, db, _ := demoRT(t)
	if err := rt.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	// The runtime's own startup entry is entry 1; three more follow it.
	alog, err := audit.Open(rt.cfg.AuditLogPath())
	if err != nil {
		t.Fatal(err)
	}
	defer alog.Close()
	for i := 0; i < 3; i++ {
		if _, err := alog.Append(audit.Entry{Time: time.Now().UTC(), PushID: "p", Repo: "d", Verdict: "release"}); err != nil {
			t.Fatal(err)
		}
	}
	anchors := audit.NewRecordingSink(audit.LogSink{Logger: quietLog()})
	srv := &githttp.Server{Repos: func(name string) bool { _, ok := rt.cfg.Repos[name]; return ok }}
	if err := rt.mountPublic(srv, &gateway.Reviewer{Config: rt.cfg, DB: db}, anchors); err != nil {
		t.Fatal(err)
	}
	h, _, err := clientIPHandlersAnon(rt.cfg, rt.Anonymiser(), srv, nil)
	if err != nil {
		t.Fatal(err)
	}

	rr := publicGET(t, h, "/demo/audit")
	body := rr.Body.String()
	if rr.Code != http.StatusOK || !strings.Contains(body, "Chain verifies: 4 entries since the last demo reset.") ||
		!strings.Contains(body, "No anchor has been published since the last demo reset") {
		t.Fatalf("GET /demo/audit = %d:\n%s", rr.Code, body)
	}
	if got := rr.Header().Get("Content-Security-Policy"); strings.Contains(got, "script-src") {
		t.Errorf("CSP has a script source: %q", got)
	}

	// The Anchorer publishes through the sink; the page then shows that anchor.
	if err := audit.NewAnchorer(alog, anchors, quietLog()).Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if got := anchors.Anchors(); len(got) != 1 || got[0].Seq != 4 {
		t.Fatalf("recorded anchors = %+v", got)
	}
	if body := publicGET(t, h, "/demo/audit").Body.String(); !strings.Contains(body, "(entry 4); entries after 4 are not covered yet.") {
		t.Errorf("the published anchor is not on the page:\n%s", body)
	}

	// Nothing about it on the admin listener.
	admin := githttp.AdminMux(nil, func() error { return nil }, "test")
	for _, p := range []string{"/demo/audit", "/demo/audit/tamper"} {
		for _, m := range []string{http.MethodGet, http.MethodPost} {
			r := httptest.NewRequest(m, p, nil)
			rec := httptest.NewRecorder()
			admin.ServeHTTP(rec, r)
			if rec.Code != http.StatusNotFound {
				t.Errorf("admin %s %s = %d, want 404", m, p, rec.Code)
			}
		}
	}
}

// The recording sink only forwards: what serve logs for an anchor is
// byte-for-byte what the log sink alone would have logged.
func TestRecordingSinkLeavesTheAnchorLogLineUntouched(t *testing.T) {
	a := audit.Anchor{Seq: 7, Hash: strings.Repeat("ab", 32), Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	logLine := func(wrap bool) string {
		var sb strings.Builder
		l := slog.New(slog.NewTextHandler(&sb, &slog.HandlerOptions{ReplaceAttr: func(_ []string, at slog.Attr) slog.Attr {
			if at.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return at
		}}))
		var sink audit.Sink = audit.LogSink{Logger: l}
		if wrap {
			sink = audit.NewRecordingSink(sink)
		}
		if err := sink.Publish(context.Background(), a); err != nil {
			t.Fatal(err)
		}
		return sb.String()
	}
	plain, wrapped := logLine(false), logLine(true)
	if plain == "" || plain != wrapped {
		t.Errorf("log output differs:\n plain:   %q\n wrapped: %q", plain, wrapped)
	}
}
