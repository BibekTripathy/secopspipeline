package e2e

// The overview counts come from the audit log, so they survive a restart of
// `gateway serve` and include decisions made by other processes.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// overviewHoldBlockPolicy holds any secret except a GitHub token, which is
// blocked. Under it the corpus cases below give a hold and a block.
const overviewHoldBlockPolicy = `version: 1
default: release
fail_closed: true
rules:
  - name: block-github-token
    scanner: secrets
    rule_id: github-token
    action: block
  - name: hold-secrets
    scanner: secrets
    action: hold
`

type ovCounts struct {
	Released int `json:"released"`
	Blocked  int `json:"blocked"`
	Held     int `json:"held"`
	Approved int `json:"approved"`
	Rejected int `json:"rejected"`
	Expired  int `json:"expired"`
}

type ovResponse struct {
	Since   *string `json:"since"`
	Windows struct {
		H24 ovCounts `json:"24h"`
		D7  ovCounts `json:"7d"`
		All ovCounts `json:"all"`
	} `json:"windows"`
	AuditIntact    bool `json:"audit_intact"`
	HeldPending    int  `json:"held_pending"`
	ForwardPending int  `json:"forward_pending"`
	Released       int  `json:"released"`
	Blocked        int  `json:"blocked"`
	Held           int  `json:"held"`
}

func getOverview(t *testing.T, s *Session) ([]byte, ovResponse) {
	t.Helper()
	r := s.Send(t, Request{Method: "GET", Path: "/api/overview"})
	if r.Status != http.StatusOK {
		t.Fatalf("GET /api/overview: %d %s", r.Status, r.Body)
	}
	var o ovResponse
	if err := json.Unmarshal(r.Body, &o); err != nil {
		t.Fatalf("overview is not JSON: %v: %s", err, r.Body)
	}
	return r.Body, o
}

func TestOverviewCountsSurviveRestart(t *testing.T) {
	f := newServeFixtureWithPolicy(t, overviewHoldBlockPolicy)
	wt := f.NewWorkTree(t)
	cHold1 := corpusCase(t, "aws-key-in-dotenv")
	cBlock := corpusCase(t, "github-token-ghp")
	f.Plant(cHold1.Secret, cBlock.Secret)

	// Two releases, two holds, one block.
	seed := daSeed(t, f, wt)
	wt.Git(t, "checkout", "--quiet", "-b", "feature/clean", seed)
	cleanSha := wt.Commit(t, "docs", map[string]string{"docs.md": "hello\n"})
	if out, err := wt.Push("feature/clean"); err != nil {
		t.Fatalf("clean push refused: %v\n%s", err, out)
	}
	f.WaitUpstreamRev(t, "refs/heads/feature/clean", cleanSha, daWait)

	wt.Git(t, "checkout", "--quiet", "-b", "feature/hold-a", seed)
	wt.Commit(t, "add environment config", map[string]string{cHold1.Path: cHold1.Content})
	if out, err := wt.Push("feature/hold-a"); err == nil {
		t.Fatalf("push hold-a was not held:\n%s", out)
	}
	wt.Git(t, "checkout", "--quiet", "-b", "feature/hold-b", seed)
	wt.Commit(t, "add other environment config", map[string]string{"other/" + cHold1.Path: cHold1.Content})
	if out, err := wt.Push("feature/hold-b"); err == nil {
		t.Fatalf("push hold-b was not held:\n%s", out)
	}
	wt.Git(t, "checkout", "--quiet", "-b", "feature/blocked", seed)
	wt.Commit(t, "add release script", map[string]string{cBlock.Path: cBlock.Content})
	if out, err := wt.Push("feature/blocked"); err == nil {
		t.Fatalf("push of the github token was accepted:\n%s", out)
	}

	s := f.Login(t)
	holds := daPendingIDs(t, s)
	hA, hB := holds["feature/hold-a"], holds["feature/hold-b"]
	if hA.ID == "" || hB.ID == "" {
		t.Fatalf("holds not both listed: %+v", holds)
	}

	// Approve one over HTTP (waiting for the forward to land), reject the
	// other with the CLI: a decision made by another process.
	if r := daDecide(t, s, hA.ID, "approve", "reviewed: fixture key"); r.Status != http.StatusAccepted {
		t.Fatalf("approve: %d %s", r.Status, r.Body)
	}
	daPoll(t, "the approved push to be forwarded", daWait, func() bool {
		return len(daEntries(daAudit(t, s), hA.ID)) == 3
	})
	cmd := exec.Command(f.Binary, "review", "-reject", hB.ID, "-as", "bob", "-note", "rejected: real key", "-config", f.ConfigPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if out, err := cmd.Output(); err != nil {
		t.Fatalf("gateway review -reject: %v\n%s\n%s", err, out, stderr.String())
	}
	daPoll(t, "nothing left to forward", daWait, func() bool {
		_, o := getOverview(t, s)
		return o.ForwardPending == 0 && o.HeldPending == 0
	})

	before, o := getOverview(t, s)
	want := ovCounts{Released: 2, Blocked: 1, Held: 2, Approved: 1, Rejected: 1}
	if o.Windows.All != want || o.Windows.D7 != want || o.Windows.H24 != want {
		t.Fatalf("windows = %+v, want all three to be %+v\n%s", o.Windows, want, before)
	}
	if o.Released != 2 || o.Blocked != 1 || o.Held != 2 || !o.AuditIntact || o.Since == nil {
		t.Fatalf("overview = %s", before)
	}
	if o.HeldPending != 0 || o.ForwardPending != 0 {
		t.Fatalf("pending = %d held, %d forward, want 0 and 0", o.HeldPending, o.ForwardPending)
	}
	if _, err := time.Parse(time.RFC3339, *o.Since); err != nil {
		t.Fatalf("since = %q: %v", *o.Since, err)
	}

	// Restart the gateway: sessions are gone, the counts are not.
	f.Restart(t)
	if r := s.Send(t, Request{Method: "GET", Path: "/api/overview"}); r.Status != http.StatusUnauthorized {
		t.Fatalf("old session after restart: %d, want 401", r.Status)
	}
	s = f.Login(t)
	after, _ := getOverview(t, s)
	if !bytes.Equal(before, after) {
		t.Errorf("overview changed across a restart:\nbefore %s\nafter  %s", before, after)
	}
	if strings.Contains(f.Logs(), "overview audit log not intact") {
		t.Errorf("serve logged an audit problem:\n%s", f.Logs())
	}
}
