package e2e

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// TestGitAuthFailuresRateLimited drives the real binary: after
// limits.auth_failures.free_attempts bad git credentials from one address,
// the next request is a 429 with Retry-After, and the token is never logged.
func TestGitAuthFailuresRateLimited(t *testing.T) {
	f := newServeFixtureWithOptions(t, serveOptions{
		TopExtra: "limits:\n  auth_failures:\n    free_attempts: 3\n",
	})
	const bad = "sqg_GitAuthLimitE2ENeverLogged00000000000000"
	url := "http://" + f.GitAddr + "/" + ServeRepoName + ".git/info/refs?service=git-receive-pack"
	get := func(token string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("token", token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}

	for i := 1; i <= 3; i++ {
		if r := get(bad); r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("failure %d: status %d, want 401", i, r.StatusCode)
		}
	}
	r := get(bad)
	if r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("fourth request: status %d, want 429", r.StatusCode)
	}
	if secs, err := strconv.Atoi(r.Header.Get("Retry-After")); err != nil || secs < 1 {
		t.Errorf("Retry-After = %q, want a positive integer", r.Header.Get("Retry-After"))
	}
	if strings.Contains(f.Logs(), bad) {
		t.Error("serve logs contain the presented token")
	}
}
