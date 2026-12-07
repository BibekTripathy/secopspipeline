package e2e

// The live feed (GET /demo/events) on the real binary, through the TLS proxy,
// with the SHIPPED demo policy.
//
// TestDemoFeedRedactionEndToEnd is the redaction test: it opens the stream
// first, pushes every red-team corpus case (positives and negatives) as an
// anonymous visitor, decides two holds on the public page with notes that
// carry marker strings, waits until the stream has one event per audit verdict
// the feed reports, and then asserts on the RAW bytes of the stream (ids,
// comments, event names, data) that nothing sensitive is in them, that every
// event has exactly the allowlisted shape, and that the sequence matches the
// audit log. It finishes with `gateway demo reset` from another process: the
// open stream must say so, and the next push must start a new id epoch.
//
// Fixture choices:
//   - Every push comes from its own visitor address (the proxy sets
//     CF-Connecting-IP from X-Test-Visitor), so the per-address push rate
//     limit (6/min, burst 3) never applies, as for 88 real visitors. Only the
//     global caps are raised: demo.caps.max_held_pushes and max_upstream_refs
//     to 500 (more corpus cases are held than the default 50 allows, and the
//     released ones are forwarded to the demo upstream).
//   - The stream is read by a Go client that behaves like EventSource: it
//     reads incrementally and keeps up, so the server never drops it as a slow
//     consumer.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/demo/feed"
	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
	"github.com/BibekTripathy/SecOpsPipeline/test/redteam"
)

// sseEvent is one dispatched server-sent event.
type sseEvent struct {
	ID, Event, Data string
}

// sseClient is a Go EventSource-like reader of GET /demo/events.
type sseClient struct {
	mu       sync.Mutex
	raw      bytes.Buffer // every byte received, headers excluded
	events   []sseEvent
	comments int
	retry    bool
	done     chan struct{}
	err      error
	cancel   context.CancelFunc
	header   http.Header
	status   int
}

// openSSE connects as visitor v and reads in a goroutine until Close.
func openSSE(t *testing.T, v *visitor) *sseClient {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	c := &sseClient{done: make(chan struct{}), cancel: cancel}
	req, err := http.NewRequestWithContext(ctx, "GET", v.p.URL+"/demo/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Test-Visitor", v.IP)
	req.Header.Set("Accept", "text/event-stream")
	// A client without the visitor's overall timeout (a stream outlives it).
	hc := &http.Client{Transport: v.client.Transport}
	resp, err := hc.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("GET /demo/events: %v", err)
	}
	c.status, c.header = resp.StatusCode, resp.Header
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("GET /demo/events = %d", resp.StatusCode)
	}
	t.Cleanup(c.Close)
	go func() {
		defer close(c.done)
		defer resp.Body.Close()
		br := bufio.NewReader(resp.Body)
		var cur sseEvent
		var data []string
		for {
			line, err := br.ReadString('\n')
			if line != "" {
				c.mu.Lock()
				c.raw.WriteString(line)
				c.mu.Unlock()
				l := strings.TrimRight(line, "\r\n")
				switch {
				case l == "":
					if len(data) > 0 || cur.ID != "" || cur.Event != "" {
						cur.Data = strings.Join(data, "\n")
						c.mu.Lock()
						c.events = append(c.events, cur)
						c.mu.Unlock()
					}
					cur, data = sseEvent{}, nil
				case strings.HasPrefix(l, ":"):
					c.mu.Lock()
					c.comments++
					c.mu.Unlock()
				case strings.HasPrefix(l, "retry:"):
					c.mu.Lock()
					c.retry = true
					c.mu.Unlock()
				case strings.HasPrefix(l, "id:"):
					cur.ID = strings.TrimPrefix(strings.TrimPrefix(l, "id:"), " ")
				case strings.HasPrefix(l, "event:"):
					cur.Event = strings.TrimPrefix(strings.TrimPrefix(l, "event:"), " ")
				case strings.HasPrefix(l, "data:"):
					data = append(data, strings.TrimPrefix(strings.TrimPrefix(l, "data:"), " "))
				}
			}
			if err != nil {
				c.mu.Lock()
				c.err = err
				c.mu.Unlock()
				return
			}
		}
	}()
	return c
}

func (c *sseClient) Close() { c.cancel() }

// snapshot copies the state under the lock.
func (c *sseClient) snapshot() (raw string, events []sseEvent, ended bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.done:
		ended = true
	default:
	}
	return c.raw.String(), append([]sseEvent(nil), c.events...), ended
}

// normal returns the events that are not resets.
func normalEvents(evs []sseEvent) []sseEvent {
	var out []sseEvent
	for _, e := range evs {
		if e.Event == "" {
			out = append(out, e)
		}
	}
	return out
}

var regexpFeedID = regexp.MustCompile(`^[0-9a-f]{8}\.[0-9]+$`)

// feedTypes maps the audit verdicts the feed reports to event types.
var feedTypes = map[string]string{
	"release": "released", "block": "blocked", "hold": "held",
	"approved": "approved", "rejected": "rejected", "expired": "expired",
}

// wantFeedTypes is the audit log mapped to feed event types, in order.
func wantFeedTypes(rows []auditFull) []string {
	var out []string
	for _, r := range rows {
		if ty, ok := feedTypes[r.Verdict]; ok {
			out = append(out, ty)
		}
	}
	return out
}

// waitFeedCaughtUp waits until the stream carries one normal event per audit
// verdict the feed reports (since the stream was opened, minus skip already
// accounted for), and that count holds still for a moment (no extra or
// duplicate event follows). It returns the audit rows used.
func waitFeedCaughtUp(t *testing.T, f *ServeFixture, c *sseClient, skipAudit int, timeout time.Duration) []auditFull {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var stableSince time.Time
	last := -1
	for {
		rows := auditFullRows(t, f)[skipAudit:]
		want := len(wantFeedTypes(rows))
		_, evs, ended := c.snapshot()
		got := len(normalEvents(evs))
		if ended {
			t.Fatalf("the stream ended early (%v) with %d events, want %d", c.err, got, want)
		}
		if got == want && got == last {
			if stableSince.IsZero() {
				stableSince = time.Now()
			} else if time.Since(stableSince) > 2500*time.Millisecond { // a late SARIF report waits up to 2s
				return rows
			}
		} else {
			stableSince = time.Time{}
		}
		last = got
		if time.Now().After(deadline) {
			t.Fatalf("after %v the stream has %d events, the audit log maps to %d\n%s", timeout, got, want, f.Logs())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// minDistinctiveMasked is the rule for which masked forms are forbidden: a
// Redact/Mask output that keeps at least 4 real characters (it shows a head or
// tail of the secret) and is at least 12 characters long. An all-asterisk form
// ("********") identifies nothing and can legitimately occur anywhere.
func distinctiveMasked(m string) bool {
	return len(m) >= 12 && len(strings.ReplaceAll(m, "*", "")) >= 4
}

func TestDemoFeedRedactionEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("pushes the whole red-team corpus through the real binary")
	}
	f := newDemoServeFixtureWith(t, demoServeOptions{
		ShippedPolicy: true, TLSProxy: true,
		DemoExtra: "  caps:\n    max_held_pushes: 500\n    max_upstream_refs: 500\n",
	})
	started := time.Now()
	reader := f.Proxy.newVisitor(t)
	stream := openSSE(t, reader)

	// --- the stream's headers, and its first bytes -------------------------------------
	if ct := stream.header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Errorf("Content-Type = %q", ct)
	}
	for !func() bool { stream.mu.Lock(); defer stream.mu.Unlock(); return stream.retry }() {
		if time.Since(started) > 10*time.Second {
			t.Fatal("no retry: line from the stream")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := len(auditFullRows(t, f)); got != 1 {
		t.Fatalf("expected only the demo-reset entry before the pushes, got %d rows", got)
	}

	// --- push the whole corpus ------------------------------------------------------------
	cases := redteam.Build()
	if len(cases) < 80 {
		t.Fatalf("corpus has only %d cases", len(cases))
	}
	branches := make([]string, len(cases))
	var secretsAll []secretSpec
	for i, c := range cases {
		branches[i] = fmt.Sprintf("try/qx7-%03d", i)
		if c.IsPositive() {
			f.Plant(c.Secret)
			secretsAll = append(secretsAll, newSecretSpec(t, c))
		}
	}
	// Two holds are decided on the public page: a hold whose commit carries
	// no note and whose rules are known to be held by the shipped policy.
	const approveCase, rejectCase = "aws-key-in-dotenv", "github-token-ghp"
	holdOf := map[string]string{} // case name -> hold id
	keeper := f.Proxy.newVisitor(t)
	pushed := map[string]string{} // branch -> "ok" | "refused: <first line>"
	for i, c := range cases {
		before := []string(nil)
		if c.Name == approveCase || c.Name == rejectCase {
			before = holdIDs(keeper.get200("/demo/holds"))
		}
		work := demoWork(t, f, "c"+strconv.Itoa(i), "Pat Visitor", "pat@example.com", "corpus case "+strconv.Itoa(i),
			map[string]string{c.Path: c.Content})
		out, err := proxyPush(f, f.Proxy.newVisitor(t), work, branches[i])
		switch {
		case err == nil:
			pushed[branches[i]] = "ok"
		case strings.Contains(out, "demo is full") || strings.Contains(out, "rate"):
			t.Fatalf("push %d (%s) was refused by a cap, not the policy:\n%s", i, c.Name, scrubForbidden(out, nil))
		default:
			pushed[branches[i]] = "refused"
		}
		if c.Name == approveCase || c.Name == rejectCase {
			if err == nil {
				t.Fatalf("case %s was released, the test needs it held", c.Name)
			}
			holdOf[c.Name] = newHoldID(t, keeper.get200("/demo/holds"), before)
		}
	}
	pushTime := time.Since(started)

	// --- decide two holds, with note markers -----------------------------------------------
	const approveMarker, rejectMarker = "NOTEMARK-approve-7f3a91", "NOTEMARK-reject-c2d84e"
	decide := func(caseName, which, note string) {
		id := holdOf[caseName]
		page := keeper.get200("/demo/holds/" + id)
		r := keeper.do("POST", "/demo/holds/"+id+"/"+which,
			url.Values{"csrf": {csrfOf(t, page)}, "note": {note}}, map[string]string{"Origin": f.Proxy.URL})
		if r.Status != http.StatusSeeOther {
			t.Fatalf("%s %s = %d\n%s\n%s", which, caseName, r.Status, r.Body, f.Logs())
		}
	}
	decide(approveCase, "approve", "reviewed "+approveMarker+": documented example value")
	decide(rejectCase, "reject", "rejected "+rejectMarker+": looks like a real credential")

	// --- the stream has one event per reported audit verdict -----------------------------------
	rows := waitFeedCaughtUp(t, f, stream, 0, 90*time.Second)
	raw, events, _ := stream.snapshot()
	evs := normalEvents(events)
	t.Logf("%d pushes + 2 decisions in %v; stream: %d events, %d bytes, %d comments", len(cases), pushTime.Round(time.Second), len(evs), len(raw), strings.Count(raw, ": hb"))

	// --- 1. the shape of every event ---------------------------------------------------------------
	wantKeys := []string{"rules", "severity", "time", "type"}
	sevEnum := map[string]bool{}
	for s := finding.SeverityInfo; s <= finding.SeverityCritical; s++ {
		sevEnum[s.String()] = true
	}
	type decoded struct {
		Type     string
		Rules    []string
		Severity map[string]int
		Time     time.Time
	}
	dec := make([]decoded, len(evs))
	for i, e := range evs {
		var keys map[string]json.RawMessage
		if err := json.Unmarshal([]byte(e.Data), &keys); err != nil {
			t.Fatalf("event %d data is not a JSON object: %q", i, e.Data)
		}
		var got []string
		for k := range keys {
			got = append(got, k)
		}
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(wantKeys, ",") {
			t.Errorf("event %d keys = %v, want exactly %v", i, got, wantKeys)
		}
		if b := bytes.TrimSpace(keys["rules"]); len(b) == 0 || b[0] != '[' {
			t.Errorf("event %d rules is not a JSON array: %s", i, keys["rules"])
		}
		if b := bytes.TrimSpace(keys["severity"]); len(b) == 0 || b[0] != '{' {
			t.Errorf("event %d severity is not a JSON object: %s", i, keys["severity"])
		}
		d := &dec[i]
		d.Rules = []string{}
		if err := json.Unmarshal([]byte(e.Data), &struct {
			Type     *string
			Rules    *[]string
			Severity *map[string]int
			Time     *time.Time
		}{&d.Type, &d.Rules, &d.Severity, &d.Time}); err != nil {
			t.Errorf("event %d: %v: %s", i, err, e.Data)
			continue
		}
		okType := false
		for _, ty := range feedTypes {
			okType = okType || ty == d.Type
		}
		if !okType {
			t.Errorf("event %d type = %q", i, d.Type)
		}
		for _, r := range d.Rules {
			if !feed.KnownRuleID(r) {
				t.Errorf("event %d: rule %q is not a known rule id", i, r)
			}
		}
		if !sort.StringsAreSorted(d.Rules) {
			t.Errorf("event %d rules not sorted: %v", i, d.Rules)
		}
		for k, n := range d.Severity {
			if !sevEnum[k] || n <= 0 {
				t.Errorf("event %d severity %q:%d", i, k, n)
			}
		}
		if d.Time.IsZero() || d.Time.After(time.Now().Add(time.Minute)) {
			t.Errorf("event %d time = %v", i, d.Time)
		}
		if !strings.Contains(e.ID, ".") {
			t.Errorf("event %d id = %q, want <tag>.<seq>", i, e.ID)
		}
	}

	// --- 2. cross-check with the audit log ----------------------------------------------------------
	wantTypes := wantFeedTypes(rows)
	var gotTypes []string
	for _, d := range dec {
		gotTypes = append(gotTypes, d.Type)
	}
	if strings.Join(gotTypes, ",") != strings.Join(wantTypes, ",") {
		t.Fatalf("stream types differ from the audit log\n got: %v\nwant: %v", gotTypes, wantTypes)
	}
	// The corpus pushes are the first len(cases) feed-reported audit rows (the
	// decisions come after them); a blocked or held positive carries its rule.
	var checkedRules, positivesSeen int
	feedRows := 0
	for _, r := range rows {
		if _, ok := feedTypes[r.Verdict]; !ok {
			continue
		}
		i := feedRows
		feedRows++
		if i >= len(cases) {
			continue // the two decisions, checked by type above
		}
		if !strings.HasSuffix(r.Ref, branches[i]) {
			t.Errorf("feed-reported audit row %d has ref %q, want the push of %s", i, r.Ref, branches[i])
		}
		c := cases[i]
		if c.IsPositive() {
			positivesSeen++
			if dec[i].Type == "blocked" || dec[i].Type == "held" {
				found := false
				for _, rule := range dec[i].Rules {
					found = found || rule == c.WantRule
				}
				if !found {
					t.Errorf("case %s: event %d (%s) lists rules %v, want %s", c.Name, i, dec[i].Type, dec[i].Rules, c.WantRule)
				}
				checkedRules++
			}
		}
	}
	if feedRows < len(cases)+2 {
		t.Errorf("only %d feed-reported audit rows, want at least %d", feedRows, len(cases)+2)
	}
	if checkedRules == 0 || positivesSeen == 0 {
		t.Errorf("no positive case was checked for its rule (%d of %d)", checkedRules, positivesSeen)
	}
	typeCount := map[string]int{}
	for _, ty := range gotTypes {
		typeCount[ty]++
	}
	for _, ty := range []string{"released", "blocked", "held", "approved", "rejected"} {
		if typeCount[ty] == 0 {
			t.Errorf("no %q event in %v", ty, typeCount)
		}
	}
	t.Logf("event types: %v; rules checked against the corpus: %d", typeCount, checkedRules)

	// --- 3. the raw bytes: nothing sensitive anywhere in them ------------------------------------------
	fb := forbidden{specs: secretsAll}
	// Positive controls: the checks below are not vacuous.
	if len(fb.find("control", "x"+secretsAll[0].Raw+"y")) == 0 || len(fb.find("control", "x"+secretsAll[0].Windows[0]+"y")) == 0 {
		t.Fatal("control: the forbidden-string matcher does not see a planted secret")
	}
	var distinctive int
	for _, s := range secretsAll {
		if distinctiveMasked(s.Masked) {
			distinctive++
		}
	}
	if distinctive < len(secretsAll)/2 {
		t.Fatalf("control: only %d of %d masked forms are distinctive enough to check", distinctive, len(secretsAll))
	}
	assertNoForbidden(t, fb, "the raw event stream", raw)
	for _, c := range cases {
		if !c.IsPositive() {
			continue
		}
		for what, s := range map[string]string{"Redact": secrets.Redact(c.Secret), "Mask": secrets.Mask(c.Secret)} {
			if distinctiveMasked(s) && strings.Contains(raw, s) {
				t.Errorf("the stream contains %s(%s's secret) = %q", what, c.Name, s)
			}
		}
	}
	var forbiddenWords []string
	seenActor := map[string]bool{}
	for _, r := range rows {
		if r.Actor != "" && !seenActor[r.Actor] {
			seenActor[r.Actor] = true
			forbiddenWords = append(forbiddenWords, r.Actor, strings.TrimPrefix(r.Actor, "demo-visitor:"))
		}
	}
	forbiddenWords = append(forbiddenWords, "demo-visitor", "try/", "qx7-", "198.51.100.", "203.0.113.",
		approveMarker, rejectMarker, "NOTEMARK", "note:", "via:", "Pat Visitor", "pat@example.com",
		"playground", "demo/", ".git", "sarif")
	for _, b := range branches {
		forbiddenWords = append(forbiddenWords, b)
	}
	if len(seenActor) == 0 {
		t.Error("the audit log has no visitor actors; the visitor-hash check would be empty")
	}
	for _, w := range forbiddenWords {
		if strings.Contains(raw, w) {
			t.Errorf("the stream contains %q", w)
		}
	}
	// Only fixed vocabulary is on the wire: every line is a field the feed
	// defines, and every data value was shape-checked above.
	for _, line := range strings.Split(raw, "\n") {
		switch {
		case line == "", line == ": hb", strings.HasPrefix(line, "retry: "), strings.HasPrefix(line, "data: "), line == "event: reset":
		case strings.HasPrefix(line, "id: "):
			if !regexpFeedID.MatchString(strings.TrimPrefix(line, "id: ")) {
				t.Errorf("odd id line %q", line)
			}
		default:
			t.Errorf("unexpected line on the stream: %q", line)
		}
	}

	f.cli(t, "audit", "-verify")

	// --- 4. reset from another process ------------------------------------------------------------------
	idBefore := evs[len(evs)-1].ID
	tagBefore := strings.SplitN(idBefore, ".", 2)[0]
	nBefore := len(stream.snapshotEvents())
	if out := f.cli(t, "demo", "reset"); !strings.Contains(out, "demo reset complete") {
		t.Fatalf("unexpected reset output:\n%s", out)
	}
	var resetEv *sseEvent
	for deadline := time.Now().Add(15 * time.Second); resetEv == nil; time.Sleep(50 * time.Millisecond) {
		for _, e := range stream.snapshotEvents()[nBefore:] {
			if e.Event == "reset" {
				e := e
				resetEv = &e
				break
			}
		}
		if resetEv == nil && time.Now().After(deadline) {
			t.Fatalf("no reset event on the open stream within 15s\n%s", f.Logs())
		}
	}
	if resetEv.Data != "{}" {
		t.Errorf("reset event data = %q, want {}", resetEv.Data)
	}

	after := demoWork(t, f, "after-reset", "Pat Visitor", "pat@example.com", "after the reset", map[string]string{"after.txt": "hello\n"})
	if out, err := proxyPush(f, f.Proxy.newVisitor(t), after, "try/qx7-after"); err != nil {
		t.Fatalf("push after the reset: %v\n%s", err, out)
	}
	var post *sseEvent
	for deadline := time.Now().Add(15 * time.Second); post == nil; time.Sleep(50 * time.Millisecond) {
		all := stream.snapshotEvents()
		for _, e := range all[nBefore:] {
			if e.Event == "" {
				e := e
				post = &e
				break
			}
		}
		if post == nil && time.Now().After(deadline) {
			t.Fatalf("no event after the reset push within 15s\n%s", f.Logs())
		}
	}
	parts := strings.SplitN(post.ID, ".", 2)
	seq, _ := strconv.Atoi(parts[1])
	if parts[0] == tagBefore {
		t.Errorf("the epoch tag %q did not change across the reset", tagBefore)
	}
	if seq < 1 || seq > 3 {
		t.Errorf("first event after the reset has seq %d, want a restarted count (1..3), id %s", seq, post.ID)
	}
	if !strings.Contains(post.Data, `"type":"released"`) {
		t.Errorf("event after the reset = %s, want a release", post.Data)
	}
	// A new client only gets the new chain's event(s), not the old 90.
	fresh := openSSE(t, f.Proxy.newVisitor(t))
	for deadline := time.Now().Add(10 * time.Second); len(normalEvents(fresh.snapshotEvents())) == 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a fresh client got no replay after the reset")
		}
	}
	if n := len(normalEvents(fresh.snapshotEvents())); n != 1 {
		t.Errorf("a fresh client after the reset got %d events, want 1", n)
	}
	rawAfter, _, _ := stream.snapshot()
	assertNoForbidden(t, fb, "the raw event stream (after the reset)", rawAfter)
	if strings.Contains(rawAfter, "try/") {
		t.Error("the stream contains a ref after the reset")
	}

	// The feed is read-only: the chain still verifies, and serve never complained.
	f.cli(t, "audit", "-verify")
	if lines := grepLines(f.Logs(), "feed"); strings.Contains(strings.ToLower(lines), "error") || strings.Contains(lines, "dropped") {
		t.Errorf("serve logged a feed problem:\n%s", lines)
	}
	t.Logf("whole test took %v", time.Since(started).Round(time.Second))
}

func (c *sseClient) snapshotEvents() []sseEvent {
	_, evs, _ := c.snapshot()
	return evs
}
