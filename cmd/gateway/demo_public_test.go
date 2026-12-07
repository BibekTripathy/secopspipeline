package main

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
	if err := rt.mountPublic(srv, nil); err != nil {
		t.Fatal(err)
	}
	if srv.Public != nil {
		t.Fatal("normal mode set a Public handler")
	}
	for _, p := range []string{"/", "/demo/holds", "/demo/upstream", "/demo/events", "/metrics", "/static/demo.css"} {
		if rr := publicGET(t, srv, p); rr.Code != http.StatusNotFound {
			t.Errorf("normal mode GET %s = %d, want 404", p, rr.Code)
		}
	}
}

func TestDemoModePublicListenerServesOnlyTheDemoPages(t *testing.T) {
	ctx := context.Background()
	rt, db, _ := demoRT(t)
	if err := rt.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	srv := &githttp.Server{Repos: func(name string) bool { _, ok := rt.cfg.Repos[name]; return ok }}
	if err := rt.mountPublic(srv, &gateway.Reviewer{Config: rt.cfg, DB: db}); err != nil {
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
	for _, p := range []string{"/demo/holds", "/demo/upstream"} {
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
	if err := rt.mountPublic(srv, &gateway.Reviewer{Config: rt.cfg, DB: db}); err != nil {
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
