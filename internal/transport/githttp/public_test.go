package githttp

import (
	"net/http"
	"strings"
	"testing"
)

func TestNilPublicKeepsNonGitPaths404(t *testing.T) {
	_, h, _ := demoServer(t)
	for _, p := range []string{"/", "/demo/holds", "/metrics", "/api/holds", "/x"} {
		rr := doReq(h, http.MethodGet, p, visA, "", nil)
		if rr.Code != http.StatusNotFound || strings.TrimSpace(rr.Body.String()) != "404 page not found" {
			t.Errorf("GET %s = %d %q, want the plain 404", p, rr.Code, rr.Body)
		}
	}
}

func TestPublicReceivesNonGitPathsOnly(t *testing.T) {
	s, h, pushes := demoServer(t)
	var seen []string
	s.Public = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusTeapot)
	})

	for _, p := range []string{"/", "/demo/holds", "/metrics"} {
		if rr := doReq(h, http.MethodGet, p, visA, "", nil); rr.Code != http.StatusTeapot {
			t.Errorf("GET %s = %d, want it routed to Public", p, rr.Code)
		}
	}
	if len(seen) != 3 {
		t.Fatalf("Public saw %v, want the 3 non-git paths", seen)
	}

	// Git endpoints are untouched: advertise and receive still work and never
	// reach Public.
	rr := doReq(h, http.MethodGet, demoRepoPath+"/info/refs?service=git-receive-pack", visA, "", nil)
	if rr.Code != http.StatusOK || pushes.advertised != "demo/play" {
		t.Errorf("info/refs = %d (advertised %q), want 200", rr.Code, pushes.advertised)
	}
	rr = doReq(h, http.MethodPost, demoRepoPath+"/git-receive-pack", visA, "", strings.NewReader("pack"))
	if rr.Code != http.StatusOK {
		t.Errorf("receive-pack = %d, want 200", rr.Code)
	}
	// A git path that is not a configured repo stays the usual 404 / 401, not
	// a Public page.
	rr = doReq(h, http.MethodGet, "/nope.git/info/refs?service=git-receive-pack", visA, "", nil)
	if rr.Code == http.StatusTeapot {
		t.Error("an unknown repo's git endpoint was routed to Public")
	}
	if len(seen) != 3 {
		t.Errorf("Public saw git paths: %v", seen)
	}
}
