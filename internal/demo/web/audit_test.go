package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

var auditBase = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

// markerWords are the distinctive values every seeded entry carries in the
// fields the page must never show.
var markerWords = []string{"PUSHMARK", "repo-marker", "REFMARK", "ACTORMARK", "REASONMARK", "OLDREVMARK", "NEWREVMARK", "demo-visitor"}

// seedAudit appends n entries whose push id, repo, ref, actor, reasons and
// revisions are all unique markers. Entry i is at auditBase + (i-1) minutes.
func (e *env) seedAudit(n int) {
	e.t.Helper()
	have := len(e.realEntries())
	for i := have + 1; i <= have+n; i++ {
		verdict := []string{"release", "hold", "block"}[i%3]
		if i == 1 {
			verdict = "demo-reset"
		}
		_, err := e.alog.Append(audit.Entry{
			Time:   auditBase.Add(time.Duration(i-1) * time.Minute),
			PushID: fmt.Sprintf("PUSHMARK%03d", i), Repo: fmt.Sprintf("repo-marker/%d", i),
			Ref:    fmt.Sprintf("refs/heads/REFMARK%03d", i),
			OldRev: fmt.Sprintf("OLDREVMARK%03d", i), NewRev: fmt.Sprintf("NEWREVMARK%03d", i),
			Actor: fmt.Sprintf("demo-visitor:ACTORMARK%03d", i), Verdict: verdict,
			Reasons: []string{fmt.Sprintf("REASONMARK%03d", i)}, FindingCount: 2, Attempt: 1,
		})
		if err != nil {
			e.t.Fatal(err)
		}
	}
}

// realEntries reads the real log with the verifier's own walker (a test may
// read the file; the pages may not).
func (e *env) realEntries() []audit.Entry {
	e.t.Helper()
	var out []audit.Entry
	if _, err := audit.Walk(e.auditPath, func(_ int, en audit.Entry) { out = append(out, en) }); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		e.t.Fatalf("real log does not verify: %v", err)
	}
	return out
}

func (e *env) rawLog() []byte {
	e.t.Helper()
	b, err := os.ReadFile(e.auditPath)
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

// rewriteLog replaces the real log's bytes in the test (as an attacker with
// disk access would) and gives it a new mtime, so the snapshot changes.
func (e *env) rewriteLog(b []byte) {
	e.t.Helper()
	if err := os.WriteFile(e.auditPath, b, 0o600); err != nil {
		e.t.Fatal(err)
	}
	mt := time.Now().Add(time.Duration(len(b)%97+1) * time.Hour)
	if err := os.Chtimes(e.auditPath, mt, mt); err != nil {
		e.t.Fatal(err)
	}
}

type fakeAnchors struct {
	mu sync.Mutex
	as []audit.Anchor
}

func (f *fakeAnchors) Anchors() []audit.Anchor {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]audit.Anchor(nil), f.as...)
}

func (f *fakeAnchors) set(as ...audit.Anchor) {
	f.mu.Lock()
	f.as = as
	f.mu.Unlock()
}

// anchorAt is the anchor the gateway would have published for entry seq, taken
// from the real log.
func (e *env) anchorAt(seq int, at time.Time) audit.Anchor {
	e.t.Helper()
	es := e.realEntries()
	if seq < 1 || seq > len(es) {
		e.t.Fatalf("no entry %d", seq)
	}
	return audit.Anchor{Seq: seq, Hash: es[seq-1].Hash, Time: at}
}

func (e *env) getAudit(cookies ...*http.Cookie) *httptest.ResponseRecorder {
	return e.get("/demo/audit", cookies...)
}

func (e *env) loadAuditForm(cookies ...*http.Cookie) form {
	e.t.Helper()
	rr := e.getAudit(cookies...)
	if rr.Code != http.StatusOK {
		e.t.Fatalf("GET /demo/audit = %d: %s", rr.Code, rr.Body)
	}
	m := csrfFieldRe.FindStringSubmatch(rr.Body.String())
	if m == nil {
		e.t.Fatalf("no csrf field in the audit page:\n%s", rr.Body)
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

// formFrom builds the CSRF pair a page that has no form still hands out: its
// cookie, and the field the form would have carried.
func (e *env) formFrom(rr *httptest.ResponseRecorder) form {
	e.t.Helper()
	for _, c := range rr.Result().Cookies() {
		if c.Name == csrfCookie {
			return form{cookie: &http.Cookie{Name: csrfCookie, Value: c.Value}, field: e.h.csrf.mac(c.Value)}
		}
	}
	e.t.Fatal("no csrf cookie")
	return form{}
}

func tv(seq int, field, value, mode string) url.Values {
	return url.Values{"seq": {strconv.Itoa(seq)}, "field": {field}, "new_value": {value}, "mode": {mode}}
}

// tamper posts a tamper form.
func (e *env) tamper(f form, v url.Values, o postOpts) *httptest.ResponseRecorder {
	e.t.Helper()
	vals := url.Values{}
	for k, vs := range v {
		vals[k] = vs
	}
	field := f.field
	if o.field != "" {
		field = o.field
	}
	if !o.noField {
		vals.Set(csrfField, field)
	}
	req := httptest.NewRequest(http.MethodPost, "/demo/audit/tamper", strings.NewReader(vals.Encode()))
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

// text is a response body with HTML escapes undone, so sentences with
// apostrophes can be compared.
func text(rr *httptest.ResponseRecorder) string { return html.UnescapeString(rr.Body.String()) }

type blockT struct {
	class, prev, hash, body string
	seq                     int
}

var (
	blockRe = regexp.MustCompile(`(?s)<li class="(block[^"]*)" id="entry-(\d+)">(.*?)</li>`)
	prevRe  = regexp.MustCompile(`<dt>prev hash</dt><dd class="mono">([^<]*)</dd>`)
	hashRe  = regexp.MustCompile(`<dt>hash</dt><dd class="mono">([^<]*)</dd>`)
)

func blocksIn(t *testing.T, rr *httptest.ResponseRecorder) []blockT {
	t.Helper()
	var out []blockT
	for _, m := range blockRe.FindAllStringSubmatch(rr.Body.String(), -1) {
		b := blockT{class: m[1], body: m[3]}
		b.seq, _ = strconv.Atoi(m[2])
		if p := prevRe.FindStringSubmatch(m[3]); p != nil {
			b.prev = p[1]
		}
		if h := hashRe.FindStringSubmatch(m[3]); h != nil {
			b.hash = h[1]
		}
		out = append(out, b)
	}
	return out
}

func blockAt(t *testing.T, bs []blockT, seq int) blockT {
	t.Helper()
	for _, b := range bs {
		if b.seq == seq {
			return b
		}
	}
	t.Fatalf("no block for entry %d among %d blocks", seq, len(bs))
	return blockT{}
}

func countClass(bs []blockT, class string) int {
	n := 0
	for _, b := range bs {
		for _, c := range strings.Fields(b.class) {
			if c == class {
				n++
			}
		}
	}
	return n
}

func hasClass(b blockT, class string) bool { return countClass([]blockT{b}, class) == 1 }

func noMarkers(t *testing.T, what, body string) {
	t.Helper()
	for _, m := range markerWords {
		if strings.Contains(body, m) {
			t.Errorf("%s: the page shows %q, which belongs to an entry field it must not show", what, m)
		}
	}
}

var hex64 = regexp.MustCompile(`[0-9a-f]{64}`)

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// ---- GET /demo/audit ----

func TestAuditPageShowsALinkedChainAndNothingElse(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.seedAudit(45)
	rr := e.getAudit()
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /demo/audit = %d", rr.Code)
	}
	body := text(rr)
	if !strings.Contains(body, `class="chain-status chain-ok"`) || !strings.Contains(body, "Chain verifies: 45 entries since the last demo reset.") {
		t.Errorf("no green banner for 45 entries:\n%s", rr.Body)
	}
	bs := blocksIn(t, rr)
	if len(bs) != 30 || bs[0].seq != 16 || bs[29].seq != 45 {
		t.Fatalf("blocks = %d (first %d), want the latest 30 (16..45)", len(bs), bs[0].seq)
	}
	es := e.realEntries()
	for i, b := range bs {
		if i > 0 && b.prev != bs[i-1].hash {
			t.Errorf("block %d prev %q != block %d hash %q", b.seq, b.prev, bs[i-1].seq, bs[i-1].hash)
		}
		en := es[b.seq-1]
		if len(b.hash) != 12 || len(b.prev) != 12 || b.hash != en.Hash[:12] || b.prev != en.PrevHash[:12] {
			t.Errorf("block %d hashes %q/%q, want the 12-hex prefixes of %q/%q", b.seq, b.prev, b.hash, en.PrevHash, en.Hash)
		}
		if !strings.Contains(b.body, `<time datetime="`+en.Time.UTC().Format(time.RFC3339Nano)+`">`+en.Time.UTC().Format("2006-01-02 15:04:05 UTC")+`</time>`) {
			t.Errorf("block %d has no UTC <time>: %s", b.seq, b.body)
		}
		if !strings.Contains(b.body, en.Verdict) {
			t.Errorf("block %d does not show its verdict %q", b.seq, en.Verdict)
		}
		if hasClass(b, "link-broken") || strings.Contains(b.body, "broken") {
			t.Errorf("block %d of an intact chain is broken", b.seq)
		}
	}
	noMarkers(t, "GET", rr.Body.String())
	if hex64.MatchString(csrfFieldRe.ReplaceAllString(rr.Body.String(), "")) {
		t.Error("an intact page shows a full 64-hex hash")
	}
	if strings.Contains(rr.Body.String(), "198.51.100") || strings.Contains(rr.Body.String(), "203.0.113") {
		t.Error("the page carries a visitor address")
	}
	// The form: 30 entries to choose from, three fields, two modes.
	if n := strings.Count(rr.Body.String(), "<option value=\""); n != 30+3 {
		t.Errorf("%d options, want 30 seqs + 3 fields", n)
	}
	for _, want := range []string{`name="seq"`, `name="field"`, `name="new_value" type="text" maxlength="64" required`,
		`name="mode" value="edit" checked`, `name="mode" value="recompute"`, `<legend>`, "Edit one entry",
		"Smarter attacker: also recompute every later hash", "Tamper with the copy",
		"the real log is never written", `action="/demo/audit/tamper"`} {
		if !strings.Contains(rr.Body.String(), want) {
			t.Errorf("the form lacks %q", want)
		}
	}
	// The cookie that goes with the CSRF field.
	var got bool
	for _, c := range rr.Result().Cookies() {
		got = got || c.Name == csrfCookie
	}
	if !got {
		t.Error("no csrf cookie")
	}
	wantHeaders(t, rr, "GET /demo/audit")
	// The nav of every page links to it.
	if !strings.Contains(e.get("/").Body.String(), `href="/demo/audit"`) {
		t.Error("the landing page has no Audit log link")
	}
}

func TestAuditPageWithFewEntriesAndWithNone(t *testing.T) {
	e := newEnv(t, envOpts{})
	if rr := e.getAudit(); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "The audit log is empty") ||
		strings.Contains(rr.Body.String(), "<form") || len(blocksIn(t, rr)) != 0 {
		t.Errorf("empty log: %d\n%s", rr.Code, rr.Body)
	}
	if err := os.Remove(e.auditPath); err != nil {
		t.Fatal(err)
	}
	if rr := e.getAudit(); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "The audit log is empty") {
		t.Errorf("missing log: %d\n%s", rr.Code, rr.Body)
	}
	// A POST against a missing log is an invalid entry, not an error.
	f := e.formFrom(e.getAudit())
	if rr := e.tamper(f, tv(1, "verdict", "x", "edit"), postOpts{}); rr.Code != http.StatusBadRequest {
		t.Errorf("tamper on a missing log = %d, want 400", rr.Code)
	}

	e2 := newEnv(t, envOpts{})
	e2.seedAudit(5)
	rr := e2.getAudit()
	if bs := blocksIn(t, rr); len(bs) != 5 || !strings.Contains(rr.Body.String(), "Chain verifies: 5 entries since the last demo reset.") {
		t.Errorf("5 entries: %d blocks\n%s", len(bs), rr.Body)
	}
	e3 := newEnv(t, envOpts{})
	e3.seedAudit(1)
	if rr := e3.getAudit(); !strings.Contains(rr.Body.String(), "Chain verifies: 1 entry since the last demo reset.") {
		t.Errorf("1 entry:\n%s", rr.Body)
	}
}

func TestAuditPageReportsARealBrokenChain(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, raw []byte) []byte
		want   func(t *testing.T, e *env, body string)
	}{
		{"content byte", func(t *testing.T, raw []byte) []byte {
			// Entry 7's verdict, one character: the size does not change.
			lines := bytes.Split(raw, []byte("\n"))
			lines[6] = bytes.Replace(lines[6], []byte(`"verdict":"hold"`), []byte(`"verdict":"holf"`), 1)
			if bytes.Equal(lines[6], bytes.Split(raw, []byte("\n"))[6]) {
				lines[6] = bytes.Replace(lines[6], []byte(`"verdict":"release"`), []byte(`"verdict":"releasf"`), 1)
			}
			if bytes.Equal(lines[6], bytes.Split(raw, []byte("\n"))[6]) {
				lines[6] = bytes.Replace(lines[6], []byte(`"verdict":"block"`), []byte(`"verdict":"blocl"`), 1)
			}
			return bytes.Join(lines, []byte("\n"))
		}, func(t *testing.T, e *env, body string) {
			_, err := audit.Verify(e.auditPath)
			ce, ok := err.(*audit.ChainError)
			if !ok || ce.Seq != 7 || ce.Kind != audit.ChainContentHash {
				t.Fatalf("the fixture is not broken at 7: %v", err)
			}
			want := fmt.Sprintf("The real audit log does not verify: entry 7, its contents no longer match its stored hash, stored %s, recomputed %s.", ce.Stored, ce.Recomputed)
			if !strings.Contains(body, want) {
				t.Errorf("banner missing %q", want)
			}
			if strings.Contains(body, ce.PushID) {
				t.Error("the banner shows a push id")
			}
		}},
		{"prev link", func(t *testing.T, raw []byte) []byte {
			lines := bytes.Split(raw, []byte("\n"))
			i := bytes.Index(lines[8], []byte(`"prev_hash":"`)) + len(`"prev_hash":"`)
			c := lines[8][i]
			if c == 'a' {
				lines[8][i] = 'b'
			} else {
				lines[8][i] = 'a'
			}
			return bytes.Join(lines, []byte("\n"))
		}, func(t *testing.T, e *env, body string) {
			_, err := audit.Verify(e.auditPath)
			ce, ok := err.(*audit.ChainError)
			if !ok || ce.Seq != 9 || ce.Kind != audit.ChainPrevHash {
				t.Fatalf("the fixture is not broken at 9: %v", err)
			}
			want := fmt.Sprintf("The real audit log does not verify: entry 9, its link to the previous entry is broken, stored %s, recomputed %s.", ce.Stored, ce.Recomputed)
			if !strings.Contains(body, want) {
				t.Errorf("banner missing %q", want)
			}
		}},
		{"garbage line", func(t *testing.T, raw []byte) []byte {
			lines := bytes.Split(raw, []byte("\n"))
			lines[4] = []byte("this is not json PUSHMARK005")
			return bytes.Join(lines, []byte("\n"))
		}, func(t *testing.T, e *env, body string) {
			if !strings.Contains(body, "The real audit log does not verify: entry 5, the line is not a valid entry.") {
				t.Errorf("no parse banner:\n%s", body)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, envOpts{})
			e.seedAudit(20)
			// A first GET fills the cache; the edit on disk changes the
			// snapshot, so the next GET must walk again.
			if rr := e.getAudit(); !strings.Contains(rr.Body.String(), "chain-ok") {
				t.Fatalf("intact log not green:\n%s", rr.Body)
			}
			e.rewriteLog(c.mutate(t, e.rawLog()))
			rr := e.getAudit()
			body := text(rr)
			if rr.Code != http.StatusOK || !strings.Contains(body, `class="chain-status chain-bad"`) || strings.Contains(body, "chain-ok") {
				t.Fatalf("no red banner: %d\n%s", rr.Code, body)
			}
			c.want(t, e, body)
			noMarkers(t, c.name, body)
			if blockAt(t, blocksIn(t, rr), 20).seq != 20 {
				t.Error("blocks missing")
			}
		})
	}
}

func TestAuditPageCacheIsKeyedBySnapshotAndNeedsNoSlot(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.seedAudit(10)
	if rr := e.getAudit(); rr.Code != http.StatusOK {
		t.Fatal(rr.Code)
	}
	for i := 0; i < tamperSlots; i++ {
		e.h.tamperSem <- struct{}{}
	}
	// A hit reads nothing and needs no slot.
	if rr := e.getAudit(); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "10 entries") {
		t.Fatalf("cache hit with every slot taken = %d", rr.Code)
	}
	// The log changes: a miss needs a slot, and there is none.
	e.seedAudit(1)
	rr := e.getAudit()
	if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") != "5" {
		t.Fatalf("miss with every slot taken = %d Retry-After %q, want 503 and 5", rr.Code, rr.Header().Get("Retry-After"))
	}
	for i := 0; i < tamperSlots; i++ {
		<-e.h.tamperSem
	}
	if rr := e.getAudit(); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "11 entries") {
		t.Fatalf("after the slots were freed = %d\n%s", rr.Code, rr.Body)
	}
	// The anchors are part of the key: a new anchor shows without a log change.
	fa := &fakeAnchors{}
	e2 := newEnv(t, envOpts{anchors: fa, anchorInterval: 5 * time.Minute})
	e2.seedAudit(10)
	if body := e2.getAudit().Body.String(); !strings.Contains(body, "No anchor has been published since the last demo reset.") {
		t.Fatalf("no anchor yet:\n%s", body)
	}
	fa.set(e2.anchorAt(8, auditBase.Add(time.Hour)))
	if body := e2.getAudit().Body.String(); !strings.Contains(body, "Matches the anchor published at") {
		t.Fatalf("the new anchor is not shown:\n%s", body)
	}
}

func TestAuditPageResetDropsTheCache(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.seedAudit(10)
	if !strings.Contains(e.getAudit().Body.String(), "chain-ok") {
		t.Fatal("not green")
	}
	// Change the content but keep size and mtime: only the cache can be stale.
	st, err := os.Stat(e.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	raw := e.rawLog()
	raw = bytes.Replace(raw, []byte(`"verdict":"hold"`), []byte(`"verdict":"holx"`), 1)
	if err := os.WriteFile(e.auditPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(e.auditPath, st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.getAudit().Body.String(), "chain-ok") {
		t.Fatal("expected the cached page (same size and mtime)")
	}
	e.h.Reset()
	if body := e.getAudit().Body.String(); !strings.Contains(body, "chain-bad") {
		t.Errorf("Reset did not drop the cache:\n%s", body)
	}
}

// ---- POST /demo/audit/tamper: edit mode ----

func TestAuditTamperEditModeBreaksTheEditedBlock(t *testing.T) {
	e := newEnv(t, envOpts{tamperPerIP: 1000})
	e.seedAudit(40) // the window is 11..40
	orig := e.rawLog()
	f := e.loadAuditForm()
	fields := []struct{ field, value string }{
		{"verdict", "approved-by-me"},
		{"repo", "evil/repo.name_1"},
		{"timestamp", "2031-05-06T07:08:09+02:00"},
	}
	for _, fv := range fields {
		for _, k := range []int{11, 12, 25, 39, 40} {
			t.Run(fmt.Sprintf("%s/%d", fv.field, k), func(t *testing.T) {
				rr := e.tamper(f, tv(k, fv.field, fv.value, "edit"), postOpts{})
				if rr.Code != http.StatusOK {
					t.Fatalf("status %d:\n%s", rr.Code, rr.Body)
				}
				body := text(rr)
				// Expected hashes from the audit package's own API.
				edit := func(en *audit.Entry) error {
					switch fv.field {
					case "verdict":
						en.Verdict = fv.value
					case "repo":
						en.Repo = fv.value
					case "timestamp":
						ts, _ := time.Parse(time.RFC3339Nano, fv.value)
						en.Time = ts
					}
					return nil
				}
				out, err := audit.Rewrite(orig, k, edit, false)
				if err != nil {
					t.Fatal(err)
				}
				_, verr := audit.VerifyBytes(out)
				ce, ok := verr.(*audit.ChainError)
				if !ok || ce.Seq != k || ce.Kind != audit.ChainContentHash {
					t.Fatalf("reference verifier: %v", verr)
				}
				es := e.realEntries()
				if ce.Stored != es[k-1].Hash || ce.Recomputed == ce.Stored || len(ce.Recomputed) != 64 {
					t.Fatalf("reference hashes: stored %s recomputed %s (entry's own hash %s)", ce.Stored, ce.Recomputed, es[k-1].Hash)
				}
				sentence := fmt.Sprintf("Entry %d's contents no longer match its stored hash: stored %s, recomputed %s.", k, ce.Stored, ce.Recomputed)
				if !strings.Contains(body, sentence) {
					t.Errorf("no sentence %q in\n%s", sentence, body)
				}
				if !strings.Contains(body, `<p class="result" role="alert">`) || strings.Count(body, sentence) != 2 {
					t.Errorf("the sentence must be in the summary and in the block (got %d)", strings.Count(body, sentence))
				}
				if fv.field == "repo" {
					if !strings.Contains(body, fmt.Sprintf("You changed the repo field of entry %d.", k)) {
						t.Error("no repo prefix")
					}
				} else if strings.Contains(body, "You changed the repo field") {
					t.Error("repo prefix on another field")
				}
				bs := blocksIn(t, rr)
				if len(bs) != 30 {
					t.Fatalf("%d blocks, want 30", len(bs))
				}
				bk := blockAt(t, bs, k)
				if !hasClass(bk, "link-broken") || !strings.Contains(bk.body, "<strong>broken</strong>") || !strings.Contains(text2(bk.body), sentence) {
					t.Errorf("block %d is not marked broken with the sentence: %s", k, bk.body)
				}
				if strings.Contains(bk.body, "aria-invalid") || strings.Contains(rr.Body.String(), "aria-invalid") {
					t.Error("aria-invalid is not valid on an li")
				}
				if n := countClass(bs, "link-broken"); n != 1 {
					t.Errorf("%d broken blocks, want only %d", n, k)
				}
				switch fv.field {
				case "verdict":
					if !strings.Contains(bk.body, fv.value) {
						t.Errorf("block %d does not show the new verdict", k)
					}
				case "timestamp":
					if !strings.Contains(bk.body, `<time datetime="2031-05-06T05:08:09Z">2031-05-06 05:08:09 UTC</time>`) {
						t.Errorf("block %d does not show the new time in UTC: %s", k, bk.body)
					}
				case "repo":
					if strings.Contains(rr.Body.String(), "evil/repo") {
						t.Error("the new repo value is in the page")
					}
				}
				// The edited copy keeps the stored hashes, so the links are intact.
				for i := 1; i < len(bs); i++ {
					if bs[i].prev != bs[i-1].hash {
						t.Errorf("link %d broken in the picture", bs[i].seq)
					}
				}
				noMarkers(t, "edit result", rr.Body.String())
				if !strings.Contains(body, "The real audit log was not touched: this is a copy made in memory for your request.") {
					t.Error("no reassurance line")
				}
				if strings.Contains(body, "chain-ok") {
					t.Error("green banner on a result page")
				}
				if !strings.Contains(rr.Body.String(), `action="/demo/audit/tamper"`) {
					t.Error("no form to try again")
				}
			})
		}
	}
	if !bytes.Equal(e.rawLog(), orig) {
		t.Fatal("the real log changed")
	}
}

// text2 unescapes an HTML fragment.
func text2(s string) string { return html.UnescapeString(s) }

func TestAuditTamperNoOpEdit(t *testing.T) {
	e := newEnv(t, envOpts{tamperPerIP: 1000})
	e.seedAudit(12)
	f := e.loadAuditForm()
	es := e.realEntries()
	for _, mode := range []string{"edit", "recompute"} {
		for _, c := range []struct{ field, value string }{
			{"verdict", es[4].Verdict},
			{"repo", es[4].Repo},
			{"timestamp", es[4].Time.UTC().Format(time.RFC3339Nano)},
		} {
			rr := e.tamper(f, tv(5, c.field, c.value, mode), postOpts{})
			body := text(rr)
			if rr.Code != http.StatusOK || !strings.Contains(body, "That value is already stored, so nothing changed and the chain still verifies.") {
				t.Errorf("%s %s no-op = %d:\n%s", mode, c.field, rr.Code, body)
			}
			if bs := blocksIn(t, rr); countClass(bs, "link-broken")+countClass(bs, "link-uncaught") != 0 {
				t.Errorf("%s %s no-op marks a block", mode, c.field)
			}
		}
	}
}

// ---- POST /demo/audit/tamper: the real log is never written ----

func TestAuditTamperNeverTouchesTheRealLog(t *testing.T) {
	fa := &fakeAnchors{}
	e := newEnv(t, envOpts{tamperPerIP: 100000, anchors: fa, anchorInterval: time.Minute})
	e.seedAudit(50)
	fa.set(e.anchorAt(40, auditBase.Add(2*time.Hour)))
	snapshot := func() (string, int64, time.Time, []string) {
		raw := e.rawLog()
		st, err := os.Stat(e.auditPath)
		if err != nil {
			t.Fatal(err)
		}
		ents, err := os.ReadDir(e.dir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, d := range ents {
			names = append(names, d.Name())
		}
		return sum(raw), st.Size(), st.ModTime(), names
	}
	h0, s0, m0, n0 := snapshot()
	f := e.loadAuditForm()
	stale := f
	reqs := 0
	do := func(rr *httptest.ResponseRecorder) { reqs++; _ = rr }
	for i := 0; i < 4; i++ {
		do(e.getAudit())
	}
	for _, mode := range []string{"edit", "recompute"} {
		for _, fv := range []struct{ field, value string }{
			{"verdict", "totally-fine"}, {"repo", "a/b"}, {"timestamp", "2040-01-01T00:00:00Z"},
		} {
			for _, k := range []int{21, 35, 40, 50} {
				do(e.tamper(f, tv(k, fv.field, fv.value, mode), postOpts{}))
			}
		}
	}
	for _, v := range []url.Values{
		tv(30, "actor", "x", "edit"), tv(30, "push_id", "x", "edit"), tv(30, "hash", strings.Repeat("a", 64), "recompute"),
		tv(30, "prev_hash", strings.Repeat("0", 64), "edit"), tv(30, "reasons", "x", "edit"), tv(30, "", "x", "edit"),
		tv(30, "verdict", strings.Repeat("a", 65), "edit"), tv(30, "verdict", "UPPER", "edit"), tv(30, "repo", "a b", "edit"),
		tv(30, "timestamp", "1999-01-01T00:00:00Z", "edit"), tv(30, "verdict", "ok", "wrong"), tv(5, "verdict", "ok", "edit"),
		tv(51, "verdict", "ok", "edit"), {"seq": {"x"}, "field": {"verdict"}, "new_value": {"ok"}, "mode": {"edit"}},
	} {
		do(e.tamper(f, v, postOpts{}))
	}
	foreign := "https://evil.example"
	do(e.tamper(f, tv(30, "verdict", "ok", "edit"), postOpts{origin: &foreign}))
	do(e.tamper(f, tv(30, "verdict", "ok", "edit"), postOpts{noField: true}))
	e.h.Reset()
	do(e.tamper(stale, tv(30, "verdict", "ok", "edit"), postOpts{}))
	f = e.loadAuditForm(f.cookie)
	do(e.tamper(f, tv(30, "verdict", "ok", "recompute"), postOpts{}))
	for reqs < 50 {
		do(e.getAudit())
	}
	h1, s1, m1, n1 := snapshot()
	if h0 != h1 || s0 != s1 || !m0.Equal(m1) {
		t.Fatalf("the real log changed: sha256 %s -> %s, size %d -> %d, mtime %v -> %v", h0, h1, s0, s1, m0, m1)
	}
	if strings.Join(n0, ",") != strings.Join(n1, ",") {
		t.Errorf("files appeared next to the log: %v -> %v", n0, n1)
	}
	if _, err := audit.Verify(e.auditPath); err != nil {
		t.Errorf("the real log does not verify afterwards: %v", err)
	}
}

// ---- POST /demo/audit/tamper: recompute mode and anchors ----

func recomputedHash(t *testing.T, e *env, k, atSeq int, field, value string) string {
	t.Helper()
	out, err := audit.Rewrite(e.rawLog(), k, func(en *audit.Entry) error {
		switch field {
		case "verdict":
			en.Verdict = value
		case "repo":
			en.Repo = value
		}
		return nil
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := audit.VerifyBytes(out); err != nil {
		t.Fatalf("a recomputed copy must verify on its own: %v", err)
	}
	var h string
	_, _ = audit.WalkBytes(out, func(seq int, en audit.Entry) {
		if seq == atSeq {
			h = en.Hash
		}
	})
	return h
}

func TestAuditRecomputeIsCaughtOnlyByAnAnchor(t *testing.T) {
	const verifies = "The rewritten copy verifies on its own: every later hash was recomputed."
	fa := &fakeAnchors{}
	e := newEnv(t, envOpts{tamperPerIP: 1000, anchors: fa, anchorInterval: 5 * time.Minute})
	e.seedAudit(40)
	f := e.loadAuditForm()
	anchorTime := auditBase.Add(3 * time.Hour)
	a30 := e.anchorAt(30, anchorTime)
	fa.set(a30)

	// The GET page names the anchor and marks its block.
	rr := e.getAudit()
	wantLine := "Matches the anchor published at 2026-03-01 03:00:00 UTC (entry 30); entries after 30 are not covered yet."
	if !strings.Contains(text(rr), wantLine) {
		t.Errorf("GET lacks %q:\n%s", wantLine, rr.Body)
	}
	if b := blockAt(t, blocksIn(t, rr), 30); !hasClass(b, "anchored") || !strings.Contains(b.body, "anchored") {
		t.Errorf("block 30 is not marked anchored: %s", b.class)
	}

	// A >= k: the anchor catches it, at block A, for several k including A itself.
	for _, k := range []int{12, 20, 29, 30} {
		rr := e.tamper(f, tv(k, "verdict", "all-clear", "recompute"), postOpts{})
		body := text(rr)
		now := recomputedHash(t, e, k, 30, "verdict", "all-clear")
		if now == a30.Hash {
			t.Fatalf("the rewrite did not change the hash of entry 30 (k=%d)", k)
		}
		sentence := fmt.Sprintf("entry 30 no longer has the hash the gateway published at 2026-03-01 03:00:00 UTC: published %s, now %s.", a30.Hash, now)
		if rr.Code != http.StatusOK || !strings.Contains(body, verifies) || !strings.Contains(body, "But "+sentence) {
			t.Errorf("k=%d: %d\n%s", k, rr.Code, body)
		}
		bs := blocksIn(t, rr)
		b := blockAt(t, bs, 30)
		if !hasClass(b, "link-broken") || !strings.Contains(b.body, "<strong>broken</strong>") || !strings.Contains(text2(b.body), "E"+sentence[1:]) {
			t.Errorf("k=%d: block 30 is not red with the sentence: %s", k, b.body)
		}
		if countClass(bs, "link-broken") != 1 || countClass(bs, "link-uncaught") != 0 {
			t.Errorf("k=%d: wrong blocks marked", k)
		}
		// The copy verifies on its own, so the links in the picture are intact.
		for i := 1; i < len(bs); i++ {
			if bs[i].prev != bs[i-1].hash {
				t.Errorf("k=%d: picture link %d broken", k, bs[i].seq)
			}
		}
		noMarkers(t, "recompute result", rr.Body.String())
	}

	// A < k: no anchor covers it yet, and the page says so plainly.
	for _, k := range []int{31, 36, 40} {
		rr := e.tamper(f, tv(k, "repo", "x/y", "recompute"), postOpts{})
		body := text(rr)
		sentence := fmt.Sprintf("No published anchor covers entry %d yet (the newest covers entries up to 30); a rewrite made before the next anchor is not caught by anchoring.", k)
		if rr.Code != http.StatusOK || !strings.Contains(body, verifies) || strings.Count(body, sentence) != 2 {
			t.Errorf("k=%d: %d\n%s", k, rr.Code, body)
		}
		bs := blocksIn(t, rr)
		b := blockAt(t, bs, k)
		if !hasClass(b, "link-uncaught") || !strings.Contains(b.body, "not covered by an anchor") {
			t.Errorf("k=%d: block is not amber: %s", k, b.body)
		}
		if countClass(bs, "link-broken") != 0 || strings.Contains(body, "no longer has the hash") {
			t.Errorf("k=%d: an anchor that does not cover k must not be reported as catching it", k)
		}
		if strings.Contains(rr.Body.String(), "x/y") {
			t.Error("the repo value is shown")
		}
	}

	// The newest anchor decides: an older one below k is not used.
	fa.set(e.anchorAt(10, auditBase.Add(time.Hour)), a30)
	rr = e.tamper(f, tv(20, "verdict", "all-clear", "recompute"), postOpts{})
	if !hasClass(blockAt(t, blocksIn(t, rr), 30), "link-broken") {
		t.Error("the newest anchor (entry 30) did not catch a rewrite at entry 20")
	}
}

func TestAuditAnchorsBeforeTheResetDoNotCount(t *testing.T) {
	fa := &fakeAnchors{}
	e := newEnv(t, envOpts{tamperPerIP: 1000, anchors: fa, anchorInterval: 5 * time.Minute})
	e.seedAudit(40)
	f := e.loadAuditForm()
	// Published a second before entry 1: from the previous demo epoch.
	old := e.anchorAt(30, auditBase.Add(-time.Second))
	old.Hash = strings.Repeat("ab", 32) // it would not match this chain either
	fa.set(old)

	none := "No anchor has been published since the last demo reset. The gateway publishes one every 5m when the log has changed."
	rr := e.getAudit()
	if !strings.Contains(text(rr), none) {
		t.Errorf("GET lacks %q:\n%s", none, rr.Body)
	}
	if strings.Contains(rr.Body.String(), "no longer matches") || strings.Contains(rr.Body.String(), "chain-bad") {
		t.Error("an anchor from before the reset is reported as a mismatch")
	}
	rr = e.tamper(f, tv(20, "verdict", "all-clear", "recompute"), postOpts{})
	body := text(rr)
	if !strings.Contains(body, strings.TrimSuffix(none, ".")+", so nothing here can catch this rewrite.") {
		t.Errorf("recompute result lacks the honest sentence:\n%s", body)
	}
	if bs := blocksIn(t, rr); countClass(bs, "link-broken")+countClass(bs, "link-uncaught") != 0 {
		t.Error("a block is marked although no anchor counts")
	}
}

func TestAuditAnchoringTurnedOff(t *testing.T) {
	e := newEnv(t, envOpts{tamperPerIP: 1000, anchorInterval: 0})
	e.seedAudit(15)
	f := e.loadAuditForm()
	off := "Anchoring is turned off on this gateway (audit.anchor_interval: 0s)."
	if !strings.Contains(text(e.getAudit()), off) {
		t.Errorf("GET lacks %q", off)
	}
	rr := e.tamper(f, tv(7, "verdict", "all-clear", "recompute"), postOpts{})
	if body := text(rr); !strings.Contains(body, strings.TrimSuffix(off, ".")+", so nothing here can catch this rewrite.") {
		t.Errorf("recompute result lacks the honest sentence:\n%s", body)
	}
}

func TestAuditAnchorThatDoesNotMatchTheRealLogIsRed(t *testing.T) {
	fa := &fakeAnchors{}
	e := newEnv(t, envOpts{tamperPerIP: 1000, anchors: fa, anchorInterval: 5 * time.Minute})
	e.seedAudit(20)
	bad := e.anchorAt(12, auditBase.Add(time.Hour))
	bad.Hash = strings.Repeat("0123456789abcdef", 4)
	fa.set(bad)
	rr := e.getAudit()
	want := "The real audit log no longer matches the anchor published at 2026-03-01 01:00:00 UTC (entry 12)."
	if !strings.Contains(text(rr), `<p class="anchor-line chain-bad">`+want) {
		t.Errorf("no red anchor line %q:\n%s", want, rr.Body)
	}
	if strings.Contains(rr.Body.String(), "Matches the anchor") || strings.Contains(rr.Body.String(), "No anchor has been published") {
		t.Error("a mismatching anchor is described as matching or absent")
	}
	// A matching anchor alongside it is still reported.
	fa.set(e.anchorAt(9, auditBase.Add(30*time.Minute)), bad)
	body := text(e.getAudit())
	if !strings.Contains(body, want) || !strings.Contains(body, "Matches the anchor published at 2026-03-01 00:30:00 UTC (entry 9)") {
		t.Errorf("with a good and a bad anchor:\n%s", body)
	}
}

// ---- validation ----

func TestAuditTamperValidation(t *testing.T) {
	e := newEnv(t, envOpts{tamperPerIP: 100000})
	e.seedAudit(40) // the window is 11..40
	before := e.rawLog()
	f := e.loadAuditForm()
	bad := []struct {
		name string
		v    url.Values
		want string
	}{}
	for _, field := range []string{"actor", "push_id", "hash", "prev_hash", "reasons", "ref", "time", "unknown", ""} {
		bad = append(bad, struct {
			name string
			v    url.Values
			want string
		}{"field " + field, tv(30, field, "abc", "edit"), "That field cannot be edited here"})
	}
	add := func(name string, v url.Values) {
		bad = append(bad, struct {
			name string
			v    url.Values
			want string
		}{name, v, ""})
	}
	add("empty value", tv(30, "verdict", "", "edit"))
	add("overlong verdict", tv(30, "verdict", strings.Repeat("a", 33), "edit"))
	add("overlong repo", tv(30, "repo", strings.Repeat("a", 65), "edit"))
	add("overlong value", tv(30, "timestamp", strings.Repeat("1", 65), "edit"))
	add("verdict upper", tv(30, "verdict", "Release", "edit"))
	add("verdict space", tv(30, "verdict", "a b", "edit"))
	add("verdict underscore", tv(30, "verdict", "a_b", "edit"))
	add("verdict markup", tv(30, "verdict", "<script>", "edit"))
	add("verdict newline", tv(30, "verdict", "ok\n", "edit"))
	add("repo space", tv(30, "repo", "a b", "edit"))
	add("repo backslash", tv(30, "repo", `a\b`, "edit"))
	add("repo semicolon", tv(30, "repo", "a;b", "edit"))
	add("repo non-ascii", tv(30, "repo", "caf\u00e9/x", "edit"))
	add("timestamp words", tv(30, "timestamp", "yesterday", "edit"))
	add("timestamp no T", tv(30, "timestamp", "2026-01-02 03:04:05Z", "edit"))
	add("timestamp no zone", tv(30, "timestamp", "2026-01-02T03:04:05", "edit"))
	add("timestamp month 13", tv(30, "timestamp", "2026-13-01T00:00:00Z", "edit"))
	add("timestamp 1999", tv(30, "timestamp", "1999-12-31T23:59:59Z", "edit"))
	add("timestamp 2101", tv(30, "timestamp", "2101-01-01T00:00:00Z", "edit"))
	add("mode empty", tv(30, "verdict", "ok", ""))
	add("mode other", tv(30, "verdict", "ok", "delete"))
	add("mode upper", tv(30, "verdict", "ok", "EDIT"))
	for _, s := range []string{"0", "10", "41", "-1", "abc", "", "1e1", "30 ", "0x1e", "99999999999999999999"} {
		v := tv(30, "verdict", "ok", "edit")
		v.Set("seq", s)
		add("seq "+strconv.Quote(s), v)
	}
	noSeq := tv(30, "verdict", "ok", "edit")
	noSeq.Del("seq")
	add("seq missing", noSeq)
	for _, c := range bad {
		rr := e.tamper(f, c.v, postOpts{})
		if rr.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400:\n%s", c.name, rr.Code, rr.Body)
			continue
		}
		if c.want != "" && !strings.Contains(rr.Body.String(), c.want) {
			t.Errorf("%s: no %q in\n%s", c.name, c.want, rr.Body)
		}
		wantHeaders(t, rr, c.name)
	}
	if rr := e.tamper(f, tv(5, "verdict", "ok", "edit"), postOpts{}); !strings.Contains(rr.Body.String(), "That entry is not one of the 30 shown; reload the page") {
		t.Errorf("seq outside the window:\n%s", rr.Body)
	}
	if !bytes.Equal(e.rawLog(), before) {
		t.Fatal("the real log changed")
	}
	// The window's two ends are accepted, and so are the in-range extremes of
	// each field.
	for _, c := range []struct {
		v url.Values
	}{
		{tv(11, "verdict", "ok", "edit")}, {tv(40, "verdict", "ok", "recompute")},
		{tv(20, "verdict", strings.Repeat("a", 32), "edit")}, {tv(20, "repo", strings.Repeat("a", 64), "edit")},
		{tv(20, "timestamp", "2000-01-01T00:00:00Z", "edit")}, {tv(20, "timestamp", "2100-12-31T23:59:59.123456789Z", "edit")},
	} {
		if rr := e.tamper(f, c.v, postOpts{}); rr.Code != http.StatusOK {
			t.Errorf("%v = %d, want 200:\n%s", c.v, rr.Code, rr.Body)
		}
	}
	// A body over 4 KB is refused before anything else.
	big := tv(30, "verdict", "ok", "edit")
	big.Set("junk", strings.Repeat("x", 5000))
	if rr := e.tamper(f, big, postOpts{}); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "The form could not be read.") {
		t.Errorf("big body = %d\n%s", rr.Code, rr.Body)
	}
	// With fewer than 30 entries the window is all of them.
	e2 := newEnv(t, envOpts{})
	e2.seedAudit(5)
	f2 := e2.loadAuditForm()
	for seq, want := range map[int]int{0: 400, 1: 200, 5: 200, 6: 400} {
		if rr := e2.tamper(f2, tv(seq, "verdict", "ok", "edit"), postOpts{}); rr.Code != want {
			t.Errorf("5 entries, seq %d = %d, want %d", seq, rr.Code, want)
		}
	}
}

// ---- limits, CSRF, Origin ----

func TestAuditTamperRateLimitIsPerVisitorAndResets(t *testing.T) {
	e := newEnv(t, envOpts{tamperPerIP: 3})
	e.seedAudit(15)
	f := e.loadAuditForm()
	ok := tv(10, "verdict", "ok", "edit")
	for i := 0; i < 3; i++ {
		if rr := e.tamper(f, ok, postOpts{}); rr.Code != http.StatusOK {
			t.Fatalf("attempt %d = %d", i, rr.Code)
		}
	}
	rr := e.tamper(f, ok, postOpts{})
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("fourth attempt = %d Retry-After %q, want 429", rr.Code, rr.Header().Get("Retry-After"))
	}
	if secs, err := strconv.Atoi(rr.Header().Get("Retry-After")); err != nil || secs < 1 || secs > 61 {
		t.Errorf("Retry-After = %q", rr.Header().Get("Retry-After"))
	}
	wantHeaders(t, rr, "429")
	// Invalid requests count too (the limiter runs before validation).
	if rr := e.tamper(f, tv(10, "actor", "x", "edit"), postOpts{}); rr.Code != http.StatusTooManyRequests {
		t.Errorf("a limited visitor's invalid request = %d, want 429", rr.Code)
	}
	// Another visitor is not affected.
	if rr := e.tamper(f, ok, postOpts{remoteAddr: "203.0.113.99:1"}); rr.Code != http.StatusOK {
		t.Errorf("another visitor = %d, want 200", rr.Code)
	}
	// A reset forgets the limiter.
	e.h.Reset()
	f = e.loadAuditForm(f.cookie)
	if rr := e.tamper(f, ok, postOpts{}); rr.Code != http.StatusOK {
		t.Errorf("after reset = %d, want 200", rr.Code)
	}
}

func TestAuditTamperRefusals(t *testing.T) {
	e := newEnv(t, envOpts{tamperPerIP: 2})
	e.seedAudit(15)
	f := e.loadAuditForm()
	ok := tv(10, "verdict", "ok", "edit")
	foreign, none := "https://evil.example", ""
	staleCookie := &http.Cookie{Name: csrfCookie, Value: strings.Repeat("ab", 32)}
	for name, o := range map[string]postOpts{
		"foreign origin":   {origin: &foreign},
		"no origin":        {origin: &none},
		"no csrf field":    {noField: true},
		"wrong csrf field": {field: strings.Repeat("0", 64)},
		"other cookie":     {cookie: staleCookie},
	} {
		// Five refusals in a row never reach the limiter (limit 2).
		for i := 0; i < 5; i++ {
			rr := e.tamper(f, ok, o)
			if rr.Code != http.StatusForbidden {
				t.Errorf("%s = %d, want 403", name, rr.Code)
			}
			if i == 0 {
				wantHeaders(t, rr, name)
			}
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/demo/audit/tamper", strings.NewReader(url.Values{"csrf": {f.field}, "seq": {"10"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", publicURL)
	if rr := e.do(req); rr.Code != http.StatusForbidden {
		t.Errorf("no cookie = %d, want 403", rr.Code)
	}
	if rr := e.tamper(f, ok, postOpts{}); rr.Code != http.StatusOK {
		t.Errorf("a valid request after all those refusals = %d", rr.Code)
	}
	// A form issued before a reset stops working.
	e.h.Reset()
	if rr := e.tamper(f, ok, postOpts{}); rr.Code != http.StatusForbidden {
		t.Errorf("pre-reset form = %d, want 403", rr.Code)
	}
	// Other methods and unknown tamper paths are plain 404/405s, not pages.
	if rr := e.get("/demo/audit/tamper"); rr.Code == http.StatusOK {
		t.Errorf("GET /demo/audit/tamper = %d", rr.Code)
	}
	if rr := e.get("/demo/audit/other"); rr.Code != http.StatusNotFound {
		t.Errorf("GET /demo/audit/other = %d", rr.Code)
	}
}

func TestAuditTamperBusyGives503(t *testing.T) {
	e := newEnv(t, envOpts{tamperPerIP: 1000})
	e.seedAudit(15)
	f := e.loadAuditForm()
	for i := 0; i < tamperSlots; i++ {
		e.h.tamperSem <- struct{}{}
	}
	ok := tv(10, "verdict", "ok", "edit")
	rr := e.tamper(f, ok, postOpts{})
	if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") != "5" {
		t.Fatalf("busy POST = %d Retry-After %q, want 503 and 5", rr.Code, rr.Header().Get("Retry-After"))
	}
	wantHeaders(t, rr, "503")
	// Checks that cost nothing still come first.
	foreign := "https://evil.example"
	if rr := e.tamper(f, ok, postOpts{origin: &foreign}); rr.Code != http.StatusForbidden {
		t.Errorf("busy + foreign origin = %d, want 403", rr.Code)
	}
	if rr := e.tamper(f, tv(10, "actor", "x", "edit"), postOpts{}); rr.Code != http.StatusBadRequest {
		t.Errorf("busy + invalid = %d, want 400", rr.Code)
	}
	for i := 0; i < tamperSlots; i++ {
		<-e.h.tamperSem
	}
	if rr := e.tamper(f, ok, postOpts{}); rr.Code != http.StatusOK {
		t.Errorf("after the slots were freed = %d", rr.Code)
	}
	if len(e.h.tamperSem) != 0 {
		t.Errorf("%d slots still held after the requests", len(e.h.tamperSem))
	}
}

func TestAuditTamperConcurrentRequestsAreBounded(t *testing.T) {
	e := newEnv(t, envOpts{tamperPerIP: 100000})
	e.seedAudit(30)
	f := e.loadAuditForm()
	var wg sync.WaitGroup
	codes := make(chan int, 40)
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			mode := []string{"edit", "recompute"}[i%2]
			codes <- e.tamper(f, tv(20+i%10, "verdict", "v"+strconv.Itoa(i), mode), postOpts{}).Code
		}(i)
	}
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != http.StatusOK && c != http.StatusServiceUnavailable {
			t.Errorf("concurrent request = %d, want 200 or 503", c)
		}
	}
	if len(e.h.tamperSem) != 0 {
		t.Errorf("%d slots leaked", len(e.h.tamperSem))
	}
}

// ---- over the cap ----

func TestAuditOverTheCapSaysSoPlainly(t *testing.T) {
	e := newEnv(t, envOpts{tamperMax: 65536})
	e.seedAudit(400)
	st, err := os.Stat(e.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() <= 65536 {
		t.Fatalf("fixture is only %d bytes", st.Size())
	}
	want := fmt.Sprintf("The audit log is larger than this page copies (%d bytes, limit 65536); it is reset every 6h.", st.Size())
	rr := e.getAudit()
	if rr.Code != http.StatusOK || !strings.Contains(text(rr), want) {
		t.Fatalf("GET over the cap = %d, want %q:\n%s", rr.Code, want, rr.Body)
	}
	if strings.Contains(rr.Body.String(), "<form") || len(blocksIn(t, rr)) != 0 || strings.Contains(rr.Body.String(), "Chain verifies") {
		t.Error("the over-cap page shows a chain or a form it did not verify")
	}
	f := e.formFrom(rr)
	rr = e.tamper(f, tv(380, "verdict", "ok", "edit"), postOpts{})
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(text(rr), want) {
		t.Errorf("POST over the cap = %d:\n%s", rr.Code, rr.Body)
	}
	if len(e.h.tamperSem) != 0 {
		t.Error("a slot leaked")
	}
}

// ---- the credential guard ----

// probeScanner has one rule that matches text on every page (the footer).
func probeScanner() *gateway.ResponseScanner {
	return &gateway.ResponseScanner{Scanner: &secrets.Scanner{Rules: []secrets.Rule{{
		ID: "probe", Description: "probe", Pattern: regexp.MustCompile(`(public demo of a commit)`),
		Literals: []string{"public demo of a commit"},
	}}}}
}

// auditKinds makes one request of every response kind of both routes.
func auditKinds(t *testing.T, e *env, f form) map[string]*httptest.ResponseRecorder {
	t.Helper()
	out := map[string]*httptest.ResponseRecorder{}
	out["get"] = e.getAudit()
	out["edit"] = e.tamper(f, tv(10, "verdict", "ok", "edit"), postOpts{remoteAddr: "203.0.113.10:1"})
	out["recompute"] = e.tamper(f, tv(10, "verdict", "ok2", "recompute"), postOpts{remoteAddr: "203.0.113.11:1"})
	out["400"] = e.tamper(f, tv(10, "actor", "x", "edit"), postOpts{remoteAddr: "203.0.113.12:1"})
	foreign := "https://evil.example"
	out["403"] = e.tamper(f, tv(10, "verdict", "ok", "edit"), postOpts{origin: &foreign, remoteAddr: "203.0.113.13:1"})
	for i := 0; i < 4; i++ { // the limit is 3
		out["429"] = e.tamper(f, tv(10, "actor", "x", "edit"), postOpts{remoteAddr: "203.0.113.14:1"})
	}
	for i := 0; i < tamperSlots; i++ {
		e.h.tamperSem <- struct{}{}
	}
	out["503"] = e.tamper(f, tv(10, "verdict", "ok", "edit"), postOpts{remoteAddr: "203.0.113.15:1"})
	for i := 0; i < tamperSlots; i++ {
		<-e.h.tamperSem
	}
	return out
}

func TestAuditEveryResponseGoesThroughTheCredentialGuard(t *testing.T) {
	wantStatus := map[string]int{"get": 200, "edit": 200, "recompute": 200, "400": 400, "403": 403, "429": 429, "503": 503}

	// With the real guard, none is withheld: full 64-hex hashes in the pages do
	// not look like a credential.
	e := newEnv(t, envOpts{tamperPerIP: 3})
	e.seedAudit(15)
	for kind, rr := range auditKinds(t, e, e.loadAuditForm()) {
		if rr.Code != wantStatus[kind] || strings.Contains(rr.Body.String(), "withheld") {
			t.Errorf("%s with the real guard = %d (want %d):\n%s", kind, rr.Code, wantStatus[kind], rr.Body)
		}
	}

	// With a probe rule that matches the footer, every one is withheld.
	e = newEnv(t, envOpts{tamperPerIP: 3})
	e.seedAudit(15)
	f := e.loadAuditForm() // before the probe, which would withhold this page too
	e.h.scan = probeScanner()
	if ids := e.h.scan.Rules([]byte("a public demo of a commit quarantine gateway")); len(ids) != 1 || ids[0] != "probe" {
		t.Fatalf("the probe rule does not fire: %v", ids)
	}
	for kind, rr := range auditKinds(t, e, f) {
		if rr.Code != http.StatusInternalServerError || !strings.Contains(rr.Body.String(), withheldText) {
			t.Errorf("%s with the probe = %d, want the withheld 500:\n%s", kind, rr.Code, rr.Body)
		}
		if strings.Contains(rr.Body.String(), "Chain verifies") || strings.Contains(rr.Body.String(), "<form") {
			t.Errorf("%s: a withheld response still carries the page", kind)
		}
		wantHeaders(t, rr, kind+" (withheld)")
	}
	if logs := e.logs.String(); !strings.Contains(logs, "probe") || strings.Contains(logs, "public demo of a commit") {
		t.Errorf("the log should name the rule and never the match:\n%s", logs)
	}
}

// ---- hygiene ----

func TestAuditPagesHaveNoScriptAndLabelledControls(t *testing.T) {
	fa := &fakeAnchors{}
	e := newEnv(t, envOpts{tamperPerIP: 1000, anchors: fa, anchorInterval: time.Minute})
	e.seedAudit(35)
	fa.set(e.anchorAt(30, auditBase.Add(time.Hour)))
	f := e.loadAuditForm()
	pages := map[string]*httptest.ResponseRecorder{
		"GET":       e.getAudit(),
		"edit":      e.tamper(f, tv(20, "verdict", "ok", "edit"), postOpts{}),
		"recompute": e.tamper(f, tv(20, "verdict", "ok", "recompute"), postOpts{}),
		"400":       e.tamper(f, tv(20, "actor", "x", "edit"), postOpts{}),
	}
	onAttr := regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	styleAttr := regexp.MustCompile(`(?i)\sstyle\s*=`)
	controlRe := regexp.MustCompile(`(?i)<(input|select)\s[^>]*>`)
	idRe := regexp.MustCompile(`\sid="([^"]+)"`)
	for name, rr := range pages {
		body := rr.Body.String()
		low := strings.ToLower(body)
		if got := rr.Header().Get("Content-Security-Policy"); got != wantDefaultCSP {
			t.Errorf("%s: CSP = %q, want the strict default", name, got)
		}
		if strings.Contains(low, "<script") || onAttr.MatchString(body) || strings.Contains(low, "javascript:") || styleAttr.MatchString(body) {
			t.Errorf("%s: has a script, an on*= attribute, a javascript: URL or a style= attribute", name)
		}
		if strings.Contains(low, "<img") || strings.Contains(low, "<svg") {
			t.Errorf("%s: has an image", name)
		}
		if name == "400" {
			continue
		}
		controls := 0
		for _, m := range controlRe.FindAllString(body, -1) {
			if strings.Contains(m, `type="hidden"`) {
				continue
			}
			controls++
			id := idRe.FindStringSubmatch(m)
			if id == nil {
				t.Errorf("%s: control without an id: %s", name, m)
				continue
			}
			if !strings.Contains(body, `<label for="`+id[1]+`">`) {
				t.Errorf("%s: control %q has no <label for>", name, id[1])
			}
		}
		if controls != 5 { // seq, field, new_value, two radios
			t.Errorf("%s: %d visible controls, want 5", name, controls)
		}
		if !strings.Contains(body, "<fieldset>") || !strings.Contains(body, "<legend>") {
			t.Errorf("%s: the radios are not in a fieldset with a legend", name)
		}
		if strings.Contains(body, "aria-invalid") {
			t.Errorf("%s: aria-invalid on an li is not valid ARIA", name)
		}
	}
}

func TestAuditCSSHasTheChainStates(t *testing.T) {
	css := string(demoCSS)
	for _, want := range []string{".chain-ok", ".chain-bad", ".link-broken", ".link-uncaught", ".anchored", ".block + .block::before",
		":focus-visible", "overflow-wrap: anywhere", "var(--bad)", "var(--warn)", "var(--ok)"} {
		if !strings.Contains(css, want) {
			t.Errorf("demo.css lacks %q", want)
		}
	}
	if strings.Contains(css, "url(") {
		t.Error("demo.css loads an image or font")
	}
}

func TestAuditOnlyTheTwoRoutesExist(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.seedAudit(3)
	for _, p := range []string{"/demo/audit/", "/demo/audit/tamper/x", "/demo/audit.json", "/api/audit", "/demo/audit/verify"} {
		if rr := e.get(p); rr.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", p, rr.Code)
		}
	}
	if rr := e.do(httptest.NewRequest(http.MethodPost, "/demo/audit", strings.NewReader(""))); rr.Code == http.StatusOK {
		t.Errorf("POST /demo/audit = %d", rr.Code)
	}
}

// A GET that misses the cache holds its slot while the copy is in memory, up
// to and including the analysis, like the tamper POST does.
func TestAuditGetHoldsItsSlotWhileAnalysing(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.seedAudit(10)
	held := -1
	e.h.onAnalyse = func() { held = len(e.h.tamperSem) }
	if rr := e.getAudit(); rr.Code != http.StatusOK {
		t.Fatalf("GET = %d", rr.Code)
	}
	if held != 1 {
		t.Errorf("slots held while the copy was analysed = %d, want 1", held)
	}
	if len(e.h.tamperSem) != 0 {
		t.Errorf("%d slots held after the GET", len(e.h.tamperSem))
	}
	// A cache hit never copies, so never reaches the hook.
	held = -1
	e.getAudit()
	if held != -1 {
		t.Error("a cache hit analysed a copy")
	}
}
