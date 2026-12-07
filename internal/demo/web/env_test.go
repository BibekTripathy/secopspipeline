package web

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/authlimit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/demo/feed"
	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
	"github.com/BibekTripathy/SecOpsPipeline/internal/upstream"
)

const (
	publicURL = "https://demo.example.test"
	demoRepo  = "demo/playground"
	otherRepo = "acme/api"
	// The AWS documentation's example access key id, used as a credential-shaped
	// fixture.
	exampleKeyID = "AKIAIOSFODNN7EXAMPLE"
)

// syncBuf is a goroutine-safe log sink.
type syncBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuf) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type env struct {
	t         *testing.T
	h         *Handler
	srv       http.Handler // resolver-wrapped, so a visitor hash is set
	db        *store.DB
	rev       *gateway.Reviewer
	cfg       *config.Config
	dir       string
	auditPath string
	upstream  string // demo repo's bare upstream
	userID    string
	logs      *syncBuf
	decider   Decider // what the handler uses; defaults to rev
	alog      *audit.Log
	feed      *feed.Feed // set when envOpts.withFeed
}

type envOpts struct {
	extraDemoRepos []string
	maxRefs        int
	decisions      int
	decider        func(*gateway.Reviewer) Decider
	// withFeed builds a real feed over the env's audit log and serves
	// /demo/events; the feed* values are the stream caps and heartbeat.
	withFeed  bool
	feedMax   int
	feedPerIP int
	heartbeat time.Duration
	// clientRetry is Options.FeedClientRetry.
	clientRetry time.Duration
	// anchors is Options.Anchors; anchorInterval is Config.Audit.AnchorInterval.
	anchors        AnchorSource
	anchorInterval time.Duration
	// tamperPerIP and tamperMax are the audit page caps (0 = the defaults).
	tamperPerIP int
	tamperMax   int64
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.invalid",
		"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.invalid",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newEnv(t *testing.T, o envOpts) *env {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(dir, "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	u, err := db.CreateUser(ctx, auth.User{Username: "demo-visitor", Disabled: true})
	if err != nil {
		t.Fatal(err)
	}

	repos := map[string]config.Repo{}
	mkUpstream := func(name string, demo bool) string {
		p := filepath.Join(dir, strings.ReplaceAll(name, "/", "_")+".git")
		git(t, dir, "init", "--bare", "--quiet", p)
		repos[name] = config.Repo{URL: p, Demo: demo}
		return p
	}
	up := mkUpstream(demoRepo, true)
	mkUpstream(otherRepo, false)
	for _, n := range o.extraDemoRepos {
		mkUpstream(n, true)
	}

	auditPath := filepath.Join(dir, "audit.jsonl")
	al, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { al.Close() })

	if o.maxRefs == 0 {
		o.maxRefs = 50
	}
	if o.decisions == 0 {
		o.decisions = 100
	}
	cfg := &config.Config{
		DataDir:  dir, // so Config.AuditLogPath() is auditPath
		Audit:    config.AuditConfig{AnchorInterval: o.anchorInterval},
		Repos:    repos,
		Upstream: config.UpstreamConfig{ForwardTimeout: time.Minute, ForwardMaxAttempts: 5},
		Demo: config.DemoConfig{
			Enabled: true, PublicURL: publicURL, ResetInterval: 6 * time.Hour,
			Caps: config.DemoCaps{DecisionsPerIPPerMinute: o.decisions, MaxUpstreamRefs: o.maxRefs,
				FeedMaxStreams: o.feedMax, FeedStreamsPerIP: o.feedPerIP,
				TamperPerIPPerMinute: o.tamperPerIP, TamperMaxLogBytes: o.tamperMax},
		},
	}
	logs := &syncBuf{}
	log := slog.New(slog.NewTextHandler(logs, nil))
	rev := &gateway.Reviewer{
		Config: cfg, DB: db, Audit: al,
		Outbox: &gateway.Outbox{
			Config: cfg, Store: db, Pusher: &upstream.Pusher{}, Audit: al,
			Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		},
	}
	var dec Decider = rev
	if o.decider != nil {
		dec = o.decider(rev)
	}
	var fd *feed.Feed
	if o.withFeed {
		demoDir := filepath.Join(dir, "demo")
		if err := os.MkdirAll(demoDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(demoDir, "epoch"), []byte("abcdef0123456789abcdef0123456789\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		fd, err = feed.New(feed.Options{
			AuditLog: auditPath, ReportsDir: filepath.Join(dir, "reports"), EpochDir: demoDir,
			Poll: 5 * time.Millisecond, ReportWait: 50 * time.Millisecond,
			Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		fctx, fcancel := context.WithCancel(context.Background())
		fdone := make(chan struct{})
		go func() { fd.Run(fctx); close(fdone) }()
		t.Cleanup(func() { fcancel(); fd.Close(); <-fdone })
	}
	h, err := New(Options{
		Config: cfg, DB: db, Reviewer: dec, VisitorUserID: u.ID, Log: log,
		Now:             func() time.Time { return time.Date(2026, 3, 1, 7, 30, 0, 0, time.UTC) },
		Feed:            fd,
		FeedHeartbeat:   o.heartbeat,
		FeedClientRetry: o.clientRetry,
		Anchors:         o.anchors,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := clientip.New(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	res.SetAnonymiser(func(a netip.Addr) string { return "demo-visitor:h" + strings.ReplaceAll(authlimit.Key(a), ":", "-") })
	return &env{t: t, h: h, srv: res.Wrap(h), db: db, rev: rev, cfg: cfg, dir: dir,
		auditPath: auditPath, upstream: up, userID: u.ID, logs: logs, decider: dec, alog: al, feed: fd}
}

// addHold stores a hold with a real quarantine repository, so approving it can
// forward to the repo's real bare upstream.
func (e *env) addHold(id, repo, ref string, state store.HeldState, findings ...finding.Finding) store.HeldPush {
	e.t.Helper()
	quar := filepath.Join(e.dir, "quar-"+id)
	git(e.t, e.dir, "init", "--bare", "--quiet", quar)
	tree := git(e.t, quar, "hash-object", "-t", "tree", "-w", "--stdin")
	rev := git(e.t, quar, "commit-tree", tree, "-m", "held")
	hp := store.HeldPush{
		ID: id, Repo: repo, Ref: ref, OldRev: strings.Repeat("0", 40), NewRev: rev,
		ActorUserID: e.userID, QuarantinePath: quar, Findings: findings,
		Reasons: []string{"hold-any-secret"}, CreatedAt: time.Now().Add(-5 * time.Minute), State: state,
	}
	if err := e.db.CreateHeldPush(context.Background(), hp); err != nil {
		e.t.Fatal(err)
	}
	return hp
}

func awsFinding() finding.Finding {
	return finding.Finding{
		Scanner: "secrets", RuleID: "aws-access-key-id", Severity: finding.SeverityHigh,
		Message: "AWS access key id", Redacted: "AKIA************MPLE", File: "creds.txt", Line: 1,
	}
}

func (e *env) do(req *http.Request) *httptest.ResponseRecorder {
	if req.RemoteAddr == "" || req.RemoteAddr == "192.0.2.1:1234" {
		req.RemoteAddr = "203.0.113.5:4000"
	}
	rr := httptest.NewRecorder()
	e.srv.ServeHTTP(rr, req)
	return rr
}

func (e *env) get(path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return e.do(req)
}

var csrfFieldRe = regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`)

// form is a loaded hold page's CSRF pair.
type form struct {
	cookie *http.Cookie
	field  string
}

// loadForm GETs the hold page as a visitor and returns its CSRF pair.
func (e *env) loadForm(id string, cookies ...*http.Cookie) form {
	e.t.Helper()
	rr := e.get("/demo/holds/"+id, cookies...)
	if rr.Code != http.StatusOK {
		e.t.Fatalf("GET hold page = %d: %s", rr.Code, rr.Body)
	}
	m := csrfFieldRe.FindStringSubmatch(rr.Body.String())
	if m == nil {
		e.t.Fatalf("no csrf field in the hold page:\n%s", rr.Body)
	}
	f := form{field: m[1]}
	for _, c := range rr.Result().Cookies() {
		if c.Name == csrfCookie {
			f.cookie = c
		}
	}
	if f.cookie == nil && len(cookies) > 0 {
		f.cookie = cookies[0]
	}
	if f.cookie == nil {
		e.t.Fatal("no csrf cookie set")
	}
	return f
}

type postOpts struct {
	origin     *string // nil = the public origin; "" = header absent
	cookie     *http.Cookie
	field      string
	noField    bool
	remoteAddr string
}

func ptr(s string) *string { return &s }

// post sends a decision form for hold id. verb is "approve" or "reject".
func (e *env) post(id, verb, note string, f form, o postOpts) *httptest.ResponseRecorder {
	e.t.Helper()
	v := url.Values{}
	v.Set("note", note)
	field := f.field
	if o.field != "" {
		field = o.field
	}
	if !o.noField {
		v.Set(csrfField, field)
	}
	req := httptest.NewRequest(http.MethodPost, "/demo/holds/"+id+"/"+verb, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	switch {
	case o.origin == nil:
		req.Header.Set("Origin", publicURL)
	case *o.origin != "":
		req.Header.Set("Origin", *o.origin)
	}
	c := f.cookie
	if o.cookie != nil {
		c = o.cookie
	}
	if c != nil {
		req.AddCookie(c)
	}
	if o.remoteAddr != "" {
		req.RemoteAddr = o.remoteAddr
	}
	return e.do(req)
}

type auditEntry struct {
	Actor   string   `json:"actor"`
	Verdict string   `json:"verdict"`
	Reasons []string `json:"reasons"`
}

func (e *env) audit() []auditEntry {
	e.t.Helper()
	b, err := os.ReadFile(e.auditPath)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []auditEntry
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		var a auditEntry
		if err := json.Unmarshal([]byte(line), &a); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

func (e *env) state(id string) store.HeldState {
	e.t.Helper()
	hp, err := e.db.HeldPushByID(context.Background(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return hp.State
}

func gitOut(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func parseDuration(s string) (time.Duration, error) { return time.ParseDuration(s) }
