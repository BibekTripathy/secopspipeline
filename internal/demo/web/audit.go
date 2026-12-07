package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
)

// The audit pages. GET /demo/audit shows the latest entries of the real audit
// log as a chain of linked blocks and says whether the real chain verifies.
// POST /demo/audit/tamper edits a COPY of the log in memory, runs the real
// verifier (internal/audit) on the copy and shows the result. The real log is
// only ever opened through audit.ReadSnapshot, which is read-only; nothing here
// computes a hash, and the page never carries a push id, repo, ref, actor,
// reasons, revisions or counts from an entry.

const (
	// auditWindow is how many of the latest entries the page shows and the
	// form may edit.
	auditWindow = 30
	// tamperBodyLimit bounds a tamper form post.
	tamperBodyLimit = 4 << 10
	// tamperSlots bounds the copies held in memory at once, across visitors.
	tamperSlots = 4
	// maxTamperValue is the longest new_value, in bytes.
	maxTamperValue = 64
	// hashShort is how many hex characters of a hash a block shows.
	hashShort = 12

	defaultTamperPerIP  = 10
	defaultTamperMaxLog = 2 << 20
)

// AnchorSource is what the audit page reads the published anchors from:
// *audit.RecordingSink in serve. A nil source means no anchors.
type AnchorSource interface {
	Anchors() []audit.Anchor
}

var (
	verdictRe = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	repoRe    = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,64}$`)
)

// entryRow is everything of an audit entry the page may carry. It is decoded
// from only these four JSON members, so nothing else of an entry (push id,
// repo, ref, actor, reasons, revisions, counts) is ever in memory here.
type entryRow struct {
	Seq     int
	Prev    string
	Hash    string
	Verdict string
	Time    time.Time
}

type rowJSON struct {
	Time     time.Time `json:"time"`
	Verdict  string    `json:"verdict"`
	PrevHash string    `json:"prev_hash"`
	Hash     string    `json:"hash"`
}

func parseRow(seq int, line []byte) entryRow {
	var j rowJSON
	if err := json.Unmarshal(line, &j); err != nil {
		return entryRow{Seq: seq, Verdict: "unreadable"}
	}
	return entryRow{Seq: seq, Prev: j.PrevHash, Hash: j.Hash, Verdict: j.Verdict, Time: j.Time}
}

// splitLines numbers lines exactly as the verifier does: split on '\n', one
// trailing '\r' dropped, empty lines skipped.
func splitLines(b []byte) [][]byte {
	var out [][]byte
	for len(b) > 0 {
		var line []byte
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			line, b = b[:i], b[i+1:]
		} else {
			line, b = b, nil
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) > 0 {
			out = append(out, line)
		}
	}
	return out
}

// chainFail is a chain failure without the push id.
type chainFail struct {
	Seq        int
	Kind       audit.ChainErrorKind
	Stored     string
	Recomputed string
}

// chainState is what the page knows about one copy of the log.
type chainState struct {
	Total int        // entries (non-empty lines)
	Rows  []entryRow // the latest auditWindow entries, as stored
	First time.Time  // entry 1's time: the start of this demo epoch
	Fail  *chainFail // the first chain failure, nil if the chain verifies
	// Unreadable is set when the copy failed in a way that is not a chain
	// error (a line over the reader's limit).
	Unreadable bool

	// Counting is the newest anchor that counts (published since entry 1) and
	// matches the copy. Mismatch holds the counting anchors that do not.
	Counting *audit.Anchor
	Mismatch []audit.Anchor
	// AnchorsUnchecked: the chain is broken, so anchors cannot be compared.
	AnchorsUnchecked bool
}

// analyse runs the real verifier on a copy and checks the published anchors
// against it.
func analyse(b []byte, anchors []audit.Anchor) chainState {
	lines := splitLines(b)
	st := chainState{Total: len(lines)}
	from := len(lines) - auditWindow
	if from < 0 {
		from = 0
	}
	for i := from; i < len(lines); i++ {
		st.Rows = append(st.Rows, parseRow(i+1, lines[i]))
	}
	if len(lines) > 0 {
		st.First = parseRow(1, lines[0]).Time
	}
	if _, err := audit.VerifyBytes(b); err != nil {
		var ce *audit.ChainError
		if errors.As(err, &ce) {
			st.Fail = &chainFail{Seq: ce.Seq, Kind: ce.Kind, Stored: ce.Stored, Recomputed: ce.Recomputed}
		} else {
			st.Unreadable = true
		}
		st.AnchorsUnchecked = len(anchors) > 0
		return st
	}
	// Only anchors published since entry 1 can describe this chain: an anchor
	// from before a demo reset is for a log that no longer exists.
	var cand []audit.Anchor
	for _, a := range anchors {
		if !st.First.IsZero() && !a.Time.Before(st.First) {
			cand = append(cand, a)
		}
	}
	if len(cand) == 0 {
		return st
	}
	matches := func(a audit.Anchor) bool {
		rep, err := audit.VerifyAnchorsBytes(b, []audit.Anchor{a})
		return err == nil && len(rep.Problems) == 0
	}
	// Usually every anchor matches: one pass says so.
	if rep, err := audit.VerifyAnchorsBytes(b, cand); err == nil && len(rep.Problems) == 0 {
		for _, a := range cand {
			st.Counting = newerAnchor(st.Counting, a)
		}
		return st
	}
	for _, a := range cand {
		if matches(a) {
			st.Counting = newerAnchor(st.Counting, a)
		} else {
			st.Mismatch = append(st.Mismatch, a)
		}
	}
	return st
}

func newerAnchor(cur *audit.Anchor, a audit.Anchor) *audit.Anchor {
	if cur == nil || a.Seq > cur.Seq || (a.Seq == cur.Seq && a.Time.After(cur.Time)) {
		a := a
		return &a
	}
	return cur
}

// newestMismatch is the mismatching anchor with the highest seq.
func newestMismatch(ms []audit.Anchor) audit.Anchor {
	best := ms[0]
	for _, a := range ms[1:] {
		if a.Seq > best.Seq || (a.Seq == best.Seq && a.Time.After(best.Time)) {
			best = a
		}
	}
	return best
}

// blockView is one linked block. It carries the short hashes, the verdict and
// the time of an entry and nothing else.
type blockView struct {
	Seq      int
	Prev     string
	Hash     string
	Verdict  string
	TimeISO  string
	TimeText string
	Anchored bool
	Broken   bool
	Uncaught bool
	Note     string
}

type statusLine struct {
	Text string
	Bad  bool
}

// auditPage is the data of audit.html.
type auditPage struct {
	base
	// Over, when set, replaces the chain, the form and the status: the log is
	// larger than this page copies.
	Over string
	// Empty: there are no entries.
	Empty   bool
	Banner  statusLine
	Anchors []statusLine
	Blocks  []blockView
	Seqs    []int
	CSRF    string
	// Result is the summary of a tamper request; the page then shows the
	// tampered copy instead of the real chain and its status.
	Result string
}

func short(s string) string {
	if len(s) > hashShort {
		return s[:hashShort]
	}
	return s
}

func utcTime(t time.Time) (iso, text string) {
	if t.IsZero() {
		return "", "unknown time"
	}
	t = t.UTC()
	return t.Format(time.RFC3339Nano), t.Format("2006-01-02 15:04:05 UTC")
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func blocksOf(rows []entryRow) []blockView {
	out := make([]blockView, 0, len(rows))
	for _, r := range rows {
		iso, text := utcTime(r.Time)
		out = append(out, blockView{
			Seq: r.Seq, Prev: short(r.Prev), Hash: short(r.Hash),
			Verdict: clip(r.Verdict, 40), TimeISO: iso, TimeText: text,
		})
	}
	return out
}

func markBlock(bs []blockView, seq int, f func(*blockView)) {
	for i := range bs {
		if bs[i].Seq == seq {
			f(&bs[i])
			return
		}
	}
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") }

// failWords says what a chain failure means, for the banner. It uses only the
// fields of a ChainError that are safe to publish, never its push id.
func failWords(f chainFail) string {
	switch f.Kind {
	case audit.ChainParse:
		return fmt.Sprintf("entry %d, the line is not a valid entry", f.Seq)
	case audit.ChainPrevHash:
		return fmt.Sprintf("entry %d, its link to the previous entry is broken, stored %s, recomputed %s", f.Seq, f.Stored, f.Recomputed)
	case audit.ChainContentHash:
		return fmt.Sprintf("entry %d, its contents no longer match its stored hash, stored %s, recomputed %s", f.Seq, f.Stored, f.Recomputed)
	}
	return fmt.Sprintf("entry %d, it failed verification, stored %s, recomputed %s", f.Seq, f.Stored, f.Recomputed)
}

func pluralEntries(n int) string {
	if n == 1 {
		return "1 entry"
	}
	return strconv.Itoa(n) + " entries"
}

// noAnchorLine is the anchor line when no anchor counts.
func (h *Handler) noAnchorLine() string {
	iv := h.o.Config.Audit.AnchorInterval
	if iv <= 0 {
		return "Anchoring is turned off on this gateway (audit.anchor_interval: 0s)."
	}
	return fmt.Sprintf("No anchor has been published since the last demo reset. The gateway publishes one every %s when the log has changed.", fmtInterval(iv))
}

func mismatchLine(a audit.Anchor) string {
	return fmt.Sprintf("The real audit log no longer matches the anchor published at %s (entry %d).", stamp(a.Time), a.Seq)
}

// statusOf builds the banner and the anchor lines for the real log, and marks
// the blocks they talk about.
func (h *Handler) statusOf(st chainState, bs []blockView) (statusLine, []statusLine) {
	var banner statusLine
	var lines []statusLine
	switch {
	case st.Fail != nil:
		banner = statusLine{Text: "The real audit log does not verify: " + failWords(*st.Fail) + ".", Bad: true}
		markBlock(bs, st.Fail.Seq, func(b *blockView) {
			b.Broken = true
			b.Note = "This entry fails verification."
		})
	case st.Unreadable:
		banner = statusLine{Text: "The real audit log does not verify: it could not be read to the end.", Bad: true}
	default:
		banner = statusLine{Text: fmt.Sprintf("Chain verifies: %s since the last demo reset.", pluralEntries(st.Total))}
	}
	if st.AnchorsUnchecked {
		lines = append(lines, statusLine{Text: "Published anchors cannot be compared while the chain does not verify."})
		return banner, lines
	}
	if len(st.Mismatch) > 0 {
		m := newestMismatch(st.Mismatch)
		t := mismatchLine(m)
		if n := len(st.Mismatch) - 1; n > 0 {
			t += fmt.Sprintf(" %d other published anchors do not match either.", n)
		}
		lines = append(lines, statusLine{Text: t, Bad: true})
	}
	if a := st.Counting; a != nil {
		lines = append(lines, statusLine{Text: fmt.Sprintf(
			"Matches the anchor published at %s (entry %d); entries after %d are not covered yet.", stamp(a.Time), a.Seq, a.Seq)})
		markBlock(bs, a.Seq, func(b *blockView) { b.Anchored = true })
	} else if len(st.Mismatch) == 0 {
		lines = append(lines, statusLine{Text: h.noAnchorLine()})
	}
	return banner, lines
}

func seqsOf(rows []entryRow) []int {
	out := make([]int, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.Seq)
	}
	return out
}

func (h *Handler) overCapText(size int64) string {
	return fmt.Sprintf("The audit log is larger than this page copies (%d bytes, limit %d); it is reset every %s.",
		size, h.tamperMax, fmtInterval(h.o.Config.Demo.ResetInterval))
}

// guarded writes a short message page through the credential guard, like every
// other response of the audit routes.
func (h *Handler) guarded(w http.ResponseWriter, r *http.Request, status int, title, msg, back string) {
	h.render(w, r, status, "message.html", messagePage{base: h.base(title), Message: msg, Back: back})
}

// anchors returns the published anchors, or none.
func (h *Handler) anchors() []audit.Anchor {
	if h.o.Anchors == nil {
		return nil
	}
	return h.o.Anchors.Anchors()
}

func anchorsKey(as []audit.Anchor) string {
	var b strings.Builder
	for _, a := range as {
		fmt.Fprintf(&b, "%d/%s/%d;", a.Seq, a.Hash, a.Time.UnixNano())
	}
	return b.String()
}

// acquire takes a slot of the global tamper semaphore without waiting.
func (h *Handler) acquire() bool {
	select {
	case h.tamperSem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (h *Handler) release() { <-h.tamperSem }

// busy answers a request that found every slot taken.
func (h *Handler) busy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "5")
	h.guarded(w, r, http.StatusServiceUnavailable, "Busy", "Other visitors are using this page right now. Try again in a few seconds.", "/demo/audit")
}

// auditCache holds the analysis of the last copy, keyed like the dashboard's
// audit API: by the snapshot (size and mtime), plus the anchors it was
// compared with.
type auditCache struct {
	mu   sync.Mutex
	snap audit.Snap
	key  string
	st   chainState
	ok   bool
}

func (c *auditCache) get(s audit.Snap, key string) (chainState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ok && c.snap.Size == s.Size && c.snap.ModTime.Equal(s.ModTime) && c.key == key {
		return c.st, true
	}
	return chainState{}, false
}

func (c *auditCache) put(s audit.Snap, key string, st chainState) {
	c.mu.Lock()
	c.snap, c.key, c.st, c.ok = s, key, st, true
	c.mu.Unlock()
}

func (c *auditCache) clear() {
	c.mu.Lock()
	c.ok = false
	c.st = chainState{}
	c.mu.Unlock()
}

// auditShow answers GET /demo/audit.
func (h *Handler) auditShow(w http.ResponseWriter, r *http.Request) {
	path := h.o.Config.AuditLogPath()
	anchors := h.anchors()
	key := anchorsKey(anchors)

	st := chainState{}
	snap, serr := audit.Snapshot(path)
	switch {
	case errors.Is(serr, fs.ErrNotExist):
		// A missing log is an empty chain.
	case serr != nil:
		h.log.Error("demo audit: stat the audit log", "error", serr)
		h.guarded(w, r, http.StatusInternalServerError, "Error", "The audit log could not be read.", "/")
		return
	case snap.Size > h.tamperMax:
		h.auditOver(w, r, snap.Size)
		return
	default:
		if cached, ok := h.cache.get(snap, key); ok {
			st = cached
			break
		}
		if !h.acquire() {
			h.busy(w, r)
			return
		}
		// The slot bounds the copies in memory, so it is held until the copy
		// has been analysed and the result cached.
		b, rsnap, err := audit.ReadSnapshot(path, h.tamperMax)
		switch {
		case errors.Is(err, audit.ErrTooLarge):
			h.release()
			h.auditOver(w, r, rsnap.Size)
			return
		case err != nil:
			h.release()
			h.log.Error("demo audit: read the audit log", "error", err)
			h.guarded(w, r, http.StatusInternalServerError, "Error", "The audit log could not be read.", "/")
			return
		}
		if h.onAnalyse != nil {
			h.onAnalyse()
		}
		st = analyse(b, anchors)
		h.cache.put(rsnap, key, st)
		h.release()
	}

	page := auditPage{base: h.base("Audit log")}
	if st.Total == 0 {
		page.Empty = true
	} else {
		page.Blocks = blocksOf(st.Rows)
		page.Banner, page.Anchors = h.statusOf(st, page.Blocks)
		page.Seqs = seqsOf(st.Rows)
	}
	h.auditRender(w, r, http.StatusOK, page)
}

func (h *Handler) auditOver(w http.ResponseWriter, r *http.Request, size int64) {
	h.auditRender(w, r, http.StatusOK, auditPage{base: h.base("Audit log"), Over: h.overCapText(size)})
}

// auditRender adds a fresh CSRF token to the page and renders it through the
// guard.
func (h *Handler) auditRender(w http.ResponseWriter, r *http.Request, status int, page auditPage) {
	field, err := h.formToken(w, r)
	if err != nil {
		h.log.Error("demo: csrf token", "error", err)
		h.guarded(w, r, http.StatusInternalServerError, "Error", "The page could not be rendered.", "/demo/audit")
		return
	}
	page.CSRF = field
	h.render(w, r, status, "audit.html", page)
}

// tamperBad is the 400 page of a refused edit.
func (h *Handler) tamperBad(w http.ResponseWriter, r *http.Request, msg string) {
	h.guarded(w, r, http.StatusBadRequest, "Bad request", msg, "/demo/audit")
}

// tamperValue checks new_value for its field and returns the parsed time of a
// timestamp.
func tamperValue(field, v string) (time.Time, string) {
	if len(v) < 1 || len(v) > maxTamperValue {
		return time.Time{}, "The new value must be 1 to 64 characters."
	}
	switch field {
	case "verdict":
		if !verdictRe.MatchString(v) {
			return time.Time{}, "A verdict is 1 to 32 characters: lower-case letters, digits and hyphens."
		}
	case "repo":
		if !repoRe.MatchString(v) {
			return time.Time{}, "A repo is 1 to 64 characters: letters, digits, dot, slash, underscore and hyphen."
		}
	case "timestamp":
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			return time.Time{}, "A timestamp must be in RFC 3339 form, for example 2026-01-02T03:04:05Z."
		}
		if y := t.Year(); y < 2000 || y > 2100 {
			return time.Time{}, "The year of a timestamp must be between 2000 and 2100."
		}
		return t, ""
	}
	return time.Time{}, ""
}

// auditTamper answers POST /demo/audit/tamper.
//
// The checks run in this order, each before the next can cost anything: the
// Origin is this site, the body is small and readable, the CSRF pair is valid,
// the visitor is within the rate limit, the form is valid, a global slot is
// free, the log is within the copy cap, and the entry is one of those shown.
func (h *Handler) auditTamper(w http.ResponseWriter, r *http.Request) {
	client := clientip.From(r)

	if r.Header.Get("Origin") != h.origin {
		h.guarded(w, r, http.StatusForbidden, "Refused", "This request did not come from this site, so it was refused.", "/demo/audit")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, tamperBodyLimit)
	if err := r.ParseForm(); err != nil {
		h.tamperBad(w, r, "The form could not be read.")
		return
	}
	if !h.csrfOK(r) {
		h.guarded(w, r, http.StatusForbidden, "Refused",
			"This form is missing its security token or is out of date (the demo may have been reset). Reload the page and try again.", "/demo/audit")
		return
	}
	if ok, wait := h.tamperLimiter.allow(client.LimitKey(), h.now()); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		h.guarded(w, r, http.StatusTooManyRequests, "Slow down", "Too many tamper attempts from you in the last minute. Try again shortly.", "/demo/audit")
		return
	}

	field := r.PostFormValue("field")
	switch field {
	case "verdict", "repo", "timestamp":
	default:
		h.tamperBad(w, r, "That field cannot be edited here. Only verdict, repo and timestamp can be changed.")
		return
	}
	value := r.PostFormValue("new_value")
	ts, msg := tamperValue(field, value)
	if msg != "" {
		h.tamperBad(w, r, msg)
		return
	}
	mode := r.PostFormValue("mode")
	if mode != "edit" && mode != "recompute" {
		h.tamperBad(w, r, "The mode must be edit or recompute.")
		return
	}
	rawSeq := r.PostFormValue("seq")

	if !h.acquire() {
		h.busy(w, r)
		return
	}
	defer h.release()

	path := h.o.Config.AuditLogPath()
	orig, snap, err := audit.ReadSnapshot(path, h.tamperMax)
	switch {
	case errors.Is(err, audit.ErrTooLarge):
		h.guarded(w, r, http.StatusServiceUnavailable, "Too large", h.overCapText(snap.Size), "/demo/audit")
		return
	case errors.Is(err, fs.ErrNotExist):
		orig = nil
	case err != nil:
		h.log.Error("demo tamper: read the audit log", "error", err)
		h.guarded(w, r, http.StatusInternalServerError, "Error", "The audit log could not be read.", "/demo/audit")
		return
	}

	before := analyse(orig, h.anchors())
	lo := before.Total - auditWindow + 1
	if lo < 1 {
		lo = 1
	}
	seq, perr := strconv.Atoi(rawSeq)
	if perr != nil || before.Total == 0 || seq < lo || seq > before.Total {
		h.tamperBad(w, r, "That entry is not one of the 30 shown; reload the page.")
		return
	}

	edit := func(e *audit.Entry) error {
		switch field {
		case "verdict":
			e.Verdict = value
		case "repo":
			e.Repo = value
		case "timestamp":
			e.Time = ts
		}
		return nil
	}
	rechain := mode == "recompute"
	out, err := audit.Rewrite(orig, seq, edit, rechain)
	if err != nil {
		h.log.Error("demo tamper: rewrite the copy", "seq", seq, "error", err)
		h.guarded(w, r, http.StatusInternalServerError, "Error", "The copy could not be edited.", "/demo/audit")
		return
	}

	after := analyse(out, nil)
	page := auditPage{base: h.base("Audit log: tampered copy"), Blocks: blocksOf(after.Rows), Seqs: seqsOf(before.Rows)}
	if len(page.Seqs) == 0 {
		page.Seqs = seqsOf(after.Rows)
	}
	var outcome string
	switch {
	case bytes.Equal(out, orig):
		outcome = "noop"
		page.Result = "That value is already stored, so nothing changed and the chain still verifies."
	case !rechain:
		outcome, page.Result = h.editResult(field, seq, after, page.Blocks)
	default:
		outcome, page.Result = h.recomputeResult(seq, out, before, after, page.Blocks)
	}
	if outcome == "unexpected" {
		h.log.Error("demo tamper: unexpected outcome", "field", field, "mode", mode, "seq", seq, "result", page.Result)
	}
	h.log.Info("demo tamper", append([]any{"field", field, "mode", mode, "seq", seq, "outcome", outcome}, client.LogAttrs()...)...)
	h.auditRender(w, r, http.StatusOK, page)
}

// editResult explains the verifier's verdict on a copy with one entry edited.
func (h *Handler) editResult(field string, k int, after chainState, bs []blockView) (outcome, text string) {
	f := after.Fail
	if f == nil || f.Seq != k || f.Kind != audit.ChainContentHash {
		return "unexpected", unexpectedText(after)
	}
	sentence := fmt.Sprintf("Entry %d's contents no longer match its stored hash: stored %s, recomputed %s.", k, f.Stored, f.Recomputed)
	markBlock(bs, k, func(b *blockView) { b.Broken, b.Note = true, sentence })
	if field == "repo" {
		sentence = fmt.Sprintf("You changed the repo field of entry %d. ", k) + sentence
	}
	return "edit-caught", sentence
}

func unexpectedText(after chainState) string {
	switch {
	case after.Fail != nil:
		return "Unexpected: " + failWords(*after.Fail) + "."
	case after.Unreadable:
		return "Unexpected: the edited copy could not be read to the end."
	}
	return "Unexpected: the edited copy verifies, but it is not the same as the original."
}

// recomputeResult explains what happens when the attacker also recomputes
// every later hash: the chain verifies, and only a published anchor can catch
// it. before is the analysis of the ORIGINAL copy, which is what decides which
// anchor counts, exactly as on the GET page.
func (h *Handler) recomputeResult(k int, out []byte, before, after chainState, bs []blockView) (outcome, text string) {
	if after.Fail != nil || after.Unreadable {
		return "unexpected", unexpectedText(after)
	}
	text = "The rewritten copy verifies on its own: every later hash was recomputed."
	a := before.Counting
	if a == nil {
		if len(before.Mismatch) > 0 {
			return "recompute-no-anchor", text + " " + mismatchLine(newestMismatch(before.Mismatch))
		}
		return "recompute-no-anchor", text + " " + strings.TrimSuffix(h.noAnchorLine(), ".") + ", so nothing here can catch this rewrite."
	}
	if a.Seq < k {
		s := fmt.Sprintf("No published anchor covers entry %d yet (the newest covers entries up to %d); a rewrite made before the next anchor is not caught by anchoring.", k, a.Seq)
		markBlock(bs, k, func(b *blockView) { b.Uncaught, b.Note = true, s })
		return "recompute-uncaught", text + " " + s
	}
	rep, err := audit.VerifyAnchorsBytes(out, []audit.Anchor{*a})
	if err != nil || len(rep.Problems) == 0 {
		return "unexpected", text + " Unexpected: the published anchor still matches the rewritten copy."
	}
	var now string
	_, _ = audit.WalkBytes(out, func(seq int, e audit.Entry) {
		if seq == a.Seq {
			now = e.Hash
		}
	})
	s := fmt.Sprintf("entry %d no longer has the hash the gateway published at %s: published %s, now %s.", a.Seq, stamp(a.Time), a.Hash, now)
	markBlock(bs, a.Seq, func(b *blockView) { b.Broken, b.Note = true, strings.ToUpper(s[:1])+s[1:] })
	return "recompute-caught", text + " But " + s
}
