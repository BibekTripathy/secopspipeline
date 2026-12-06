package web

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// commitTo creates a commit by author in a scratch repo and pushes it to the
// bare upstream as branch.
func (e *env) commitTo(upstream, branch, name, email, subject string) string {
	e.t.Helper()
	work := filepath.Join(e.dir, "work-"+strings.ReplaceAll(branch, "/", "-"))
	git(e.t, e.dir, "init", "--quiet", work)
	if err := os.WriteFile(filepath.Join(work, "f.txt"), []byte(branch), 0o600); err != nil {
		e.t.Fatal(err)
	}
	git(e.t, work, "add", "f.txt")
	cmd := exec.Command("git", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", subject)
	cmd.Dir = work
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME="+name, "GIT_AUTHOR_EMAIL="+email,
		"GIT_COMMITTER_NAME="+name, "GIT_COMMITTER_EMAIL="+email,
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	if out, err := cmd.CombinedOutput(); err != nil {
		e.t.Fatalf("git commit: %v\n%s", err, out)
	}
	git(e.t, work, "push", "--quiet", upstream, "HEAD:refs/heads/"+branch)
	return git(e.t, work, "rev-parse", "HEAD")
}

func TestUpstreamEmpty(t *testing.T) {
	e := newEnv(t, envOpts{})
	rr := e.get("/demo/upstream")
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "nothing has reached the upstream yet") {
		t.Errorf("empty upstream = %d:\n%s", rr.Code, rr.Body)
	}
	if !strings.HasPrefix(rr.Header().Get("Content-Type"), "text/html") {
		t.Errorf("Content-Type = %q", rr.Header().Get("Content-Type"))
	}
}

func TestUpstreamShowsMaskedSubjectAndInitialsOnly(t *testing.T) {
	e := newEnv(t, envOpts{})
	sha := e.commitTo(e.upstream, "try/aaaa1111", "Alice Marie Smith", "alice.smith@private.example", "deploy "+exampleKeyID+" now")
	long := strings.Repeat("longsubject ", 12)
	e.commitTo(e.upstream, "try/bbbb2222", "bob", "bob@private.example", long)

	rr := e.get("/demo/upstream")
	body := rr.Body.String()
	if rr.Code != http.StatusOK {
		t.Fatalf("upstream = %d:\n%s", rr.Code, body)
	}
	for _, want := range []string{"try/aaaa1111", "try/bbbb2222", sha[:8], "AMS", ">B<", "AKIA", "2026"} {
		if !strings.Contains(body, want) {
			t.Errorf("upstream page lacks %q:\n%s", want, body)
		}
	}
	for _, leak := range []string{exampleKeyID, "private.example", "alice.smith", "Alice", "Smith"} {
		if strings.Contains(body, leak) {
			t.Errorf("upstream page leaks %q", leak)
		}
	}
	if strings.Contains(body, strings.TrimSpace(long)) {
		t.Error("a long subject was not truncated")
	}
	if !strings.Contains(body, "…") {
		t.Error("truncated subject has no ellipsis")
	}
}

func TestUpstreamCapsRows(t *testing.T) {
	e := newEnv(t, envOpts{maxRefs: 2})
	for _, b := range []string{"try/a1", "try/a2", "try/a3"} {
		e.commitTo(e.upstream, b, "x y", "x@example.invalid", "s")
	}
	body := e.get("/demo/upstream").Body.String()
	if strings.Count(body, "try/a") != 2 || !strings.Contains(body, "Showing the first 2 refs") {
		t.Errorf("rows not capped at 2:\n%s", body)
	}
}

func TestUpstreamUnreadableRepoIsAGenericNotice(t *testing.T) {
	e := newEnv(t, envOpts{})
	if err := os.RemoveAll(e.upstream); err != nil {
		t.Fatal(err)
	}
	rr := e.get("/demo/upstream")
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "could not be read") || strings.Contains(rr.Body.String(), e.upstream) {
		t.Errorf("unreadable upstream = %d:\n%s", rr.Code, rr.Body)
	}
}

func TestInitialsAndTruncate(t *testing.T) {
	for in, want := range map[string]string{
		"Alice Smith": "AS", "alice": "A", "": "?", "***": "?", "a b c d": "ABC", "Élodie Dupont": "ÉD",
	} {
		if got := initials(in); got != want {
			t.Errorf("initials(%q) = %q, want %q", in, got, want)
		}
	}
	if got := truncateRunes(strings.Repeat("é", 80), 72); len([]rune(got)) != 72 || !strings.HasSuffix(got, "…") {
		t.Errorf("truncate = %d runes", len([]rune(got)))
	}
	if got := truncateRunes("short", 72); got != "short" {
		t.Errorf("truncate short = %q", got)
	}
}

func TestFmtInterval(t *testing.T) {
	for in, want := range map[string]string{"6h0m0s": "6h", "90m0s": "1h30m", "30m0s": "30m", "1m0s": "1m"} {
		d, _ := parseDuration(in)
		if got := fmtInterval(d); got != want {
			t.Errorf("fmtInterval(%s) = %q, want %q", in, got, want)
		}
	}
}
