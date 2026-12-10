// Package web serves the public pages of demo mode: a landing page with
// copy-paste pushes, the held pushes anyone may decide, and what has reached
// the demo upstreams. It is server-rendered html/template with JavaScript
// only on the landing page (the live feed), and it is mounted only on the public (git) listener in demo mode,
// through githttp.Server.Public. It registers exactly the routes below, so
// /metrics, /healthz, /api/*, /dashboard/* and every token or session route
// are plain 404s there.
package web

import (
	"bytes"
	"context"
	"embed"
	"fmt"
	"html"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/demo"
	"github.com/BibekTripathy/SecOpsPipeline/internal/demo/feed"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/demo.css
var demoCSS []byte

//go:embed static/feed.js
var feedJS []byte

// landingCSP is the CSP of GET / alone: the live feed needs one same-origin
// script and one same-origin EventSource, and Trusted Types so the script
// cannot reach an HTML sink. Every other response keeps securityHeaders' CSP,
// which has no script-src and no connect-src.
const landingCSP = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'"

// securityHeaders go on every public response, errors included. The CSP has no
// script source at all; only the landing page overrides it (landingCSP).
//
// Referrer-Policy is same-origin, not no-referrer: a browser submitting a form
// under no-referrer sends "Origin: null" on the POST, so the Origin check of
// the approve and reject handlers would refuse every real visitor. same-origin
// sends the real Origin to this site and nothing to anyone else.
//
// Cache-Control carries no-transform so a proxy cannot rewrite a page on its
// way out. Cloudflare's Email Address Obfuscation did: it turned
// "user.email=visitor@example.invalid" in the copy-paste commands into a
// protected-email link that its script then failed to decode under the CSP.
// Commands must reach the visitor byte for byte, and Cloudflare documents that
// it skips obfuscation when Cache-Control has no-transform.
var securityHeaders = map[string]string{
	"Content-Security-Policy": "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
	"X-Content-Type-Options":  "nosniff",
	"Referrer-Policy":         "same-origin",
	"Cache-Control":           "no-store, no-transform",
	"X-Frame-Options":         "DENY",
}

// viaPublicDemo is how a decision made on these pages is described in the audit
// log.
const viaPublicDemo = "public demo page"

// maxFormBytes bounds a decision form post: a note is at most
// gateway.MaxNoteLength characters.
const maxFormBytes = 32 << 10

// maxListRows bounds the held-push list page.
const maxListRows = 200

// withheldText is shown instead of a page the credential guard stopped.
const withheldText = "This page was withheld because it would have contained something that looks like a credential."

// Decider is what decides a held push: *gateway.Reviewer in serve.
type Decider interface {
	Approve(ctx context.Context, id string, who gateway.ReviewerIdentity, via, note string) (gateway.ApproveResult, error)
	Reject(ctx context.Context, id string, who gateway.ReviewerIdentity, via, note string) error
}

// Options configures a Handler.
type Options struct {
	Config *config.Config
	DB     *store.DB
	// Reviewer decides holds; its audit entries carry the visitor hash as the
	// actor and "public demo page" as the channel.
	Reviewer Decider
	// VisitorUserID is the id of the reserved, disabled demo-visitor user,
	// recorded as the reviewer's id.
	VisitorUserID string
	Log           *slog.Logger
	// Now defaults to time.Now.
	Now func() time.Time
	// GitTimeout bounds each `git for-each-ref` of the upstream page.
	// Defaults to 5s.
	GitTimeout time.Duration
	// Feed, when set, serves GET /demo/events (the live verdict feed). Nil
	// leaves the route unregistered: a plain 404.
	Feed *feed.Feed
	// FeedHeartbeat is how often an idle stream gets a ": hb" comment.
	// Defaults to 15s.
	FeedHeartbeat time.Duration
	// FeedClientRetry, when non-zero, is rendered as data-retry-ms on the
	// landing page's feed list: how long feed.js waits before it opens a new
	// event stream after the server refused one (EventSource does not retry a
	// non-200 response). Zero leaves the attribute out and the script uses its
	// default of 30 s. It exists so tests need not wait that long.
	FeedClientRetry time.Duration
	// Anchors is where GET /demo/audit reads the anchors the gateway has
	// published: *audit.RecordingSink in serve. Nil means none.
	Anchors AnchorSource
}

// Handler is the public demo site.
type Handler struct {
	o       Options
	log     *slog.Logger
	now     func() time.Time
	tmpl    *template.Template
	mux     *http.ServeMux
	scan    *gateway.ResponseScanner
	origin  string
	csrf    csrfKey
	limiter *decisionLimiter
	admit   *admission
	labels  []ruleLabel // static rule descriptions for the live feed, built once

	// The audit pages: a per-visitor limiter for the tamper POST, the global
	// slots that bound the copies held in memory, the copy cap, and the cache
	// of the last analysed log.
	tamperLimiter *decisionLimiter
	tamperSem     chan struct{}
	tamperMax     int64
	cache         auditCache
	// onAnalyse, when set (tests only), runs while a GET holds its slot and
	// its copy, just before the copy is analysed.
	onAnalyse func()
}

// New builds the Handler. It fails on a missing or unusable option rather than
// serve half a site.
func New(o Options) (*Handler, error) {
	if o.Config == nil || o.DB == nil || o.Reviewer == nil {
		return nil, fmt.Errorf("demo web: Config, DB and Reviewer are required")
	}
	origin, err := originOf(o.Config.Demo.PublicURL)
	if err != nil {
		return nil, err
	}
	t, err := template.New("demo").ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("demo web: templates: %w", err)
	}
	h := &Handler{
		o: o, tmpl: t, origin: origin, scan: gateway.NewResponseScanner(),
		log: o.Log, now: o.Now,
		limiter: newDecisionLimiter(o.Config.Demo.Caps.DecisionsPerIPPerMinute),
	}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	if h.now == nil {
		h.now = time.Now
	}
	caps := o.Config.Demo.Caps
	if caps.FeedMaxStreams <= 0 {
		caps.FeedMaxStreams = defaultFeedMaxStreams
	}
	if caps.FeedStreamsPerIP <= 0 {
		caps.FeedStreamsPerIP = defaultFeedPerIP
	}
	if caps.TamperPerIPPerMinute <= 0 {
		caps.TamperPerIPPerMinute = defaultTamperPerIP
	}
	if caps.TamperMaxLogBytes <= 0 {
		caps.TamperMaxLogBytes = defaultTamperMaxLog
	}
	h.tamperLimiter = newDecisionLimiter(caps.TamperPerIPPerMinute)
	h.tamperSem = make(chan struct{}, tamperSlots)
	h.tamperMax = caps.TamperMaxLogBytes
	h.labels = buildRuleLabels()
	h.admit = newAdmission(caps.FeedMaxStreams, caps.FeedStreamsPerIP)
	if h.o.FeedHeartbeat <= 0 {
		h.o.FeedHeartbeat = defaultFeedHeartbeat
	}
	if h.o.GitTimeout <= 0 {
		h.o.GitTimeout = 5 * time.Second
	}
	if err := h.csrf.rotate(); err != nil {
		return nil, err
	}

	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", h.landing)
	m.HandleFunc("GET /static/demo.css", h.css)
	m.HandleFunc("GET /static/feed.js", h.feedScript)
	m.HandleFunc("GET /demo/holds", h.holdsList)
	m.HandleFunc("GET /demo/holds/{id}", h.holdShow)
	m.HandleFunc("POST /demo/holds/{id}/approve", h.decide(true))
	m.HandleFunc("POST /demo/holds/{id}/reject", h.decide(false))
	m.HandleFunc("GET /demo/upstream", h.upstream)
	m.HandleFunc("GET /demo/audit", h.auditShow)
	m.HandleFunc("POST /demo/audit/tamper", h.auditTamper)
	if o.Feed != nil {
		m.HandleFunc("GET /demo/events", h.events)
	}
	// Everything else, whatever the method, is the same plain 404.
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	h.mux = m
	return h, nil
}

// originOf is the scheme://host[:port] of an https public URL.
func originOf(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("demo web: public_url %q is not an origin", raw)
	}
	return u.Scheme + "://" + u.Host, nil
}

// Reset starts a new epoch: the CSRF key is replaced (forms issued before the
// reset stop working) and every visitor's decision-rate and tamper-rate state is forgotten, and the
// audit page's cache is dropped.
// serve registers it on the demo Watcher. If the new key cannot be generated
// the old one stays and the error is logged.
func (h *Handler) Reset() {
	if err := h.csrf.rotate(); err != nil {
		h.log.Error("demo reset: could not rotate the CSRF key; the previous key stays in use", "error", err)
	}
	h.limiter.reset()
	h.tamperLimiter.reset()
	h.cache.clear()
}

// ServeHTTP sets the security headers, then routes. The headers go on before
// anything else can answer, so 404, 403, 429 and 500 carry them too.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hd := w.Header()
	for k, v := range securityHeaders {
		hd.Set(k, v)
	}
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) css(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(demoCSS)))
	_, _ = w.Write(demoCSS)
}

func (h *Handler) feedScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(feedJS)))
	_, _ = w.Write(feedJS)
}

// base is what the banner and layout of every page need.
type base struct {
	Title     string
	Interval  string
	NextReset string
}

func (h *Handler) base(title string) base {
	cfg := h.o.Config.Demo
	b := base{Title: title, Interval: fmtInterval(cfg.ResetInterval)}
	if next := demo.NextReset(h.now(), cfg.ResetInterval); !next.IsZero() {
		b.NextReset = next.UTC().Format("2006-01-02 15:04 UTC")
	}
	return b
}

// fmtInterval renders an interval for humans: 6h0m0s as "6h", 90m as "1h30m".
func fmtInterval(d time.Duration) string {
	var b strings.Builder
	if h := d / time.Hour; h > 0 {
		fmt.Fprintf(&b, "%dh", h)
	}
	if m := d % time.Hour / time.Minute; m > 0 {
		fmt.Fprintf(&b, "%dm", m)
	}
	if s := d % time.Minute / time.Second; s > 0 || b.Len() == 0 {
		fmt.Fprintf(&b, "%ds", s)
	}
	return b.String()
}

// messagePage is a plain page carrying a message: an error or a notice.
type messagePage struct {
	base
	Message string
	Back    string
}

// message writes a static message page. The text is ours, never visitor data,
// so it does not go through the guard.
func (h *Handler) message(w http.ResponseWriter, status int, title, msg, back string) {
	var buf bytes.Buffer
	if err := h.tmpl.ExecuteTemplate(&buf, "message.html", messagePage{base: h.base(title), Message: msg, Back: back}); err != nil {
		h.log.Error("demo page: render message", "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	h.send(w, status, buf.Bytes())
}

func (h *Handler) send(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// render executes a dynamic page and sends it only if it holds nothing that
// looks like a credential. The text is scanned after html.UnescapeString, so
// escaping (&#34; and friends) cannot hide a match from the line-based rules.
// A page that matches is replaced by a fixed 500; the log gets the rule ids and
// the route, never the match.
func (h *Handler) render(w http.ResponseWriter, r *http.Request, status int, name string, data any) {
	var buf bytes.Buffer
	if err := h.tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		h.log.Error("demo page: render", "template", name, "error", err)
		h.message(w, http.StatusInternalServerError, "Error", "The page could not be rendered.", "/")
		return
	}
	if ids := h.scan.Rules([]byte(html.UnescapeString(buf.String()))); len(ids) > 0 {
		h.log.Error("demo page withheld: it matched a credential rule",
			append([]any{"rules", strings.Join(ids, ","), "route", routeOf(r), "status", status}, clientip.From(r).LogAttrs()...)...)
		h.message(w, http.StatusInternalServerError, "Withheld", withheldText, "/")
		return
	}
	h.send(w, status, buf.Bytes())
}

// itemRules answers the guard's question for one list row: the ids of the rules
// that fire on its text values, using exactly the scanner the pages use.
func (h *Handler) itemRules(vals ...string) []string {
	return h.scan.Rules([]byte(html.UnescapeString(strings.Join(vals, "\n"))))
}

// routeOf names the matched route for logs: method and pattern, never the path.
func routeOf(r *http.Request) string {
	if r.Pattern == "" {
		return r.Method + " (unmatched)"
	}
	return r.Method + " " + r.Pattern
}

// decisionLimiter limits decisions per visitor key: at most n in any 60s window.
type decisionLimiter struct {
	n  int
	mu sync.Mutex
	at map[string][]time.Time
}

func newDecisionLimiter(n int) *decisionLimiter {
	return &decisionLimiter{n: n, at: map[string][]time.Time{}}
}

// allow records an attempt by key at now. When refused, wait is how long until
// the oldest attempt leaves the window.
func (l *decisionLimiter) allow(key string, now time.Time) (ok bool, wait time.Duration) {
	if l.n <= 0 {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-time.Minute)
	if len(l.at) > 4096 {
		for k, ts := range l.at {
			if len(ts) == 0 || !ts[len(ts)-1].After(cutoff) {
				delete(l.at, k)
			}
		}
	}
	ts := l.at[key]
	i := 0
	for i < len(ts) && !ts[i].After(cutoff) {
		i++
	}
	ts = ts[i:]
	if len(ts) >= l.n {
		l.at[key] = ts
		return false, ts[0].Add(time.Minute).Sub(now)
	}
	l.at[key] = append(ts, now)
	return true, 0
}

func (l *decisionLimiter) reset() {
	l.mu.Lock()
	l.at = map[string][]time.Time{}
	l.mu.Unlock()
}

func join(ids []string) string { return strings.Join(ids, ",") }
