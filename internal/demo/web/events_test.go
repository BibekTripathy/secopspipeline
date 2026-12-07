package web

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/authlimit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
	"github.com/BibekTripathy/SecOpsPipeline/internal/demo/feed"
	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/sarif"
)

// feedServer serves the env's handler the way production wraps it: behind the
// client-address resolver with the visitor anonymiser. The test client is a
// trusted proxy (127.0.0.1) that names the visitor in CF-Connecting-IP.
func feedServer(t *testing.T, e *env) *httptest.Server {
	t.Helper()
	res, err := clientip.New([]string{"127.0.0.0/8"}, "CF-Connecting-IP")
	if err != nil {
		t.Fatal(err)
	}
	res.SetAnonymiser(func(a netip.Addr) string { return "demo-visitor:h" + strings.ReplaceAll(authlimit.Key(a), ":", "-") })
	ts := httptest.NewServer(res.Wrap(e.h))
	t.Cleanup(ts.Close)
	return ts
}

// stream is one open event-stream connection, read block by block.
type stream struct {
	t      *testing.T
	resp   *http.Response
	cancel context.CancelFunc
	blocks chan string
}

// open connects as the visitor with the given address ("" means 198.51.100.1)
// and Last-Event-ID, and returns the response status and, for a 200, a stream.
func open(t *testing.T, ts *httptest.Server, visitor, lastID string) (*http.Response, *stream) {
	t.Helper()
	if visitor == "" {
		visitor = "198.51.100.1"
	}
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/demo/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("CF-Connecting-IP", visitor)
	if lastID != "" {
		req.Header.Set("Last-Event-ID", lastID)
	}
	cl := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := cl.Do(req)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		cancel()
		return resp, nil
	}
	s := &stream{t: t, resp: resp, cancel: cancel, blocks: make(chan string, 256)}
	go func() {
		defer close(s.blocks)
		sc := bufio.NewScanner(resp.Body)
		var cur []string
		for sc.Scan() {
			if line := sc.Text(); line != "" {
				cur = append(cur, line)
				continue
			}
			s.blocks <- strings.Join(cur, "\n")
			cur = nil
		}
	}()
	t.Cleanup(s.close)
	return resp, s
}

func (s *stream) close() { s.cancel(); s.resp.Body.Close() }

// next returns the next event block (lines joined by \n), failing after d.
func (s *stream) next(d time.Duration) string {
	s.t.Helper()
	select {
	case b, ok := <-s.blocks:
		if !ok {
			s.t.Fatal("stream ended")
		}
		return b
	case <-time.After(d):
		s.t.Fatalf("no event within %v", d)
	}
	return ""
}

// eventID returns the id of a block.
func eventID(b string) string {
	for _, l := range strings.Split(b, "\n") {
		if v, ok := strings.CutPrefix(l, "id: "); ok {
			return v
		}
	}
	return ""
}

// addEvent appends an audit entry and a SARIF report for it.
func addEvent(t *testing.T, e *env, verdict, push, rule string) {
	t.Helper()
	if rule != "" {
		rep := sarif.Build([]finding.Finding{{RuleID: rule, Scanner: "secrets", Severity: finding.SeverityHigh, Message: "m", File: "a.txt", Line: 1}},
			"test", map[string]string{"push_id": push})
		dir := filepath.Join(e.dir, "reports")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(filepath.Join(dir, push+".sarif.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := sarif.Write(f, rep); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	if _, err := e.alog.Append(audit.Entry{Time: time.Now().UTC(), PushID: push, Repo: demoRepo, Ref: "refs/heads/try/x",
		Actor: "demo-visitor:h1", Verdict: verdict, FindingCount: 1}); err != nil {
		t.Fatal(err)
	}
}

func pushN(n int) string { return strings.Repeat("0", 15) + string(rune('a'+n)) }

func TestEventsHeadersRetryReplayAndLiveFlush(t *testing.T) {
	e := newEnv(t, envOpts{withFeed: true})
	addEvent(t, e, "block", pushN(0), "aws-secret-access-key")
	addEvent(t, e, "release", pushN(1), "")
	ts := feedServer(t, e)
	resp, s := open(t, ts, "", "")
	if s == nil {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for k, want := range map[string]string{
		"Content-Type":      "text/event-stream; charset=utf-8",
		"Cache-Control":     "no-cache",
		"X-Accel-Buffering": "no",
	} {
		if got := resp.Header.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("CSP = %q", csp)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("nosniff missing")
	}
	if got := s.next(5 * time.Second); got != "retry: 5000" {
		t.Fatalf("first block = %q, want retry: 5000", got)
	}
	var seen []string
	for len(seen) < 2 {
		b := s.next(5 * time.Second)
		if !strings.Contains(b, "data: ") {
			t.Fatalf("block without data: %q", b)
		}
		seen = append(seen, b)
	}
	if !strings.Contains(seen[0], `"type":"blocked"`) || !strings.Contains(seen[0], "aws-secret-access-key") ||
		!strings.Contains(seen[1], `"type":"released"`) {
		t.Fatalf("replay order/content wrong: %q", seen)
	}
	if strings.Contains(seen[0], "event: ") {
		t.Errorf("a normal event carried an event: line: %q", seen[0])
	}
	// A live event after connect arrives without waiting for any later write.
	start := time.Now()
	addEvent(t, e, "hold", pushN(2), "")
	b := s.next(5 * time.Second)
	if !strings.Contains(b, `"type":"held"`) {
		t.Fatalf("live block = %q", b)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("live event took %v", d)
	}
	for _, blk := range append(seen, b) {
		var ev map[string]json.RawMessage
		for _, l := range strings.Split(blk, "\n") {
			if v, ok := strings.CutPrefix(l, "data: "); ok {
				if err := json.Unmarshal([]byte(v), &ev); err != nil {
					t.Fatal(err)
				}
			}
		}
		if len(ev) != 4 {
			t.Errorf("payload keys = %d, want 4: %q", len(ev), blk)
		}
	}
}

func TestEventsHeartbeat(t *testing.T) {
	e := newEnv(t, envOpts{withFeed: true, heartbeat: 50 * time.Millisecond})
	ts := feedServer(t, e)
	_, s := open(t, ts, "", "")
	if s == nil {
		t.Fatal("not 200")
	}
	s.next(5 * time.Second) // retry
	for i := 0; i < 3; i++ {
		if got := s.next(2 * time.Second); got != ": hb" {
			t.Fatalf("block %d = %q, want a heartbeat", i, got)
		}
	}
}

func TestEventsCaps(t *testing.T) {
	t.Run("global", func(t *testing.T) {
		e := newEnv(t, envOpts{withFeed: true, feedMax: 2, feedPerIP: 2})
		ts := feedServer(t, e)
		for _, v := range []string{"198.51.100.1", "198.51.100.2"} {
			if _, s := open(t, ts, v, ""); s == nil {
				t.Fatalf("visitor %s refused under the cap", v)
			}
		}
		resp, s := open(t, ts, "198.51.100.3", "")
		if s != nil {
			t.Fatal("third stream admitted past feed_max_streams 2")
		}
		checkFull(t, resp)
	})
	t.Run("per visitor", func(t *testing.T) {
		e := newEnv(t, envOpts{withFeed: true, feedMax: 10, feedPerIP: 1})
		ts := feedServer(t, e)
		_, first := open(t, ts, "198.51.100.1", "")
		if first == nil {
			t.Fatal("first stream refused")
		}
		resp, s := open(t, ts, "198.51.100.1", "")
		if s != nil {
			t.Fatal("second stream from the same visitor admitted")
		}
		checkFull(t, resp)
		if _, other := open(t, ts, "198.51.100.2", ""); other == nil {
			t.Fatal("another visitor was refused")
		}
		// The slot comes back when the client goes away.
		first.close()
		deadline := time.Now().Add(5 * time.Second)
		for {
			resp, s := open(t, ts, "198.51.100.1", "")
			if s != nil {
				break
			}
			resp.Body.Close()
			if time.Now().After(deadline) {
				t.Fatal("slot not released after the client disconnected")
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
}

func checkFull(t *testing.T, resp *http.Response) {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
	if resp.Header.Get("Retry-After") != "30" {
		t.Errorf("Retry-After = %q", resp.Header.Get("Retry-After"))
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	if resp.Header.Get("Content-Security-Policy") == "" {
		t.Error("refusal lacks the security headers")
	}
	b := make([]byte, 200)
	n, _ := resp.Body.Read(b)
	if !strings.Contains(string(b[:n]), "live feed is full") {
		t.Errorf("body = %q", b[:n])
	}
}

func TestEventsLastEventID(t *testing.T) {
	e := newEnv(t, envOpts{withFeed: true})
	for i := 0; i < 3; i++ {
		addEvent(t, e, "release", pushN(i), "")
	}
	ts := feedServer(t, e)
	_, s := open(t, ts, "", "")
	s.next(5 * time.Second) // retry
	var last string
	for i := 0; i < 3; i++ {
		last = eventID(s.next(5 * time.Second))
	}
	if last == "" {
		t.Fatal("events carry no id")
	}
	s.close()
	addEvent(t, e, "block", pushN(3), "")
	addEvent(t, e, "hold", pushN(4), "")
	// Wait until the feed has both before reconnecting.
	deadline := time.Now().Add(5 * time.Second)
	for {
		sub, err := e.feed.Subscribe(last)
		if err != nil {
			t.Fatal(err)
		}
		n := len(sub.Replay())
		sub.Unsubscribe()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("feed has %d newer events, want 2", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, s2 := open(t, ts, "", last)
	if got := s2.next(5 * time.Second); got != "retry: 5000" {
		t.Fatalf("first block = %q", got)
	}
	a, b := s2.next(5*time.Second), s2.next(5*time.Second)
	if !strings.Contains(a, `"type":"blocked"`) || !strings.Contains(b, `"type":"held"`) {
		t.Fatalf("resume gave %q then %q, want only the two newer events", a, b)
	}

	// An id nobody issued gets a reset, then the last events.
	_, s3 := open(t, ts, "", "garbage")
	s3.next(5 * time.Second) // retry
	rst := s3.next(5 * time.Second)
	if !strings.Contains(rst, "event: reset") || !strings.Contains(rst, "data: {}") {
		t.Fatalf("garbage id gave %q, want a reset", rst)
	}
	n := 0
	for n < 5 {
		s3.next(5 * time.Second)
		n++
	}
}

func TestEventsResetReachesOpenStreams(t *testing.T) {
	e := newEnv(t, envOpts{withFeed: true})
	ts := feedServer(t, e)
	_, s := open(t, ts, "", "")
	s.next(5 * time.Second) // retry
	e.feed.Reset()
	b := s.next(5 * time.Second)
	if !strings.Contains(b, "event: reset") || !strings.Contains(b, "data: ") {
		t.Fatalf("block = %q, want a reset event with a data line", b)
	}
}

func TestEventsDisconnectCleansUp(t *testing.T) {
	e := newEnv(t, envOpts{withFeed: true, heartbeat: 20 * time.Millisecond})
	ts := feedServer(t, e)
	// Warm up: lazily started goroutines exist before the baseline is taken.
	_, w := open(t, ts, "", "")
	w.next(5 * time.Second)
	w.close()
	waitFor(t, "warm-up subscriber gone", func() bool { return e.feed.Subscribers() == 0 })
	time.Sleep(100 * time.Millisecond)
	base := runtime.NumGoroutine()

	var ss []*stream
	for i := 0; i < 3; i++ {
		_, s := open(t, ts, "198.51.100."+string(rune('1'+i)), "")
		s.next(5 * time.Second)
		ss = append(ss, s)
	}
	if got := e.feed.Subscribers(); got != 3 {
		t.Fatalf("subscribers = %d, want 3", got)
	}
	for _, s := range ss {
		s.close()
	}
	waitFor(t, "subscribers back to 0", func() bool { return e.feed.Subscribers() == 0 })
	waitFor(t, "goroutines back to baseline", func() bool {
		http.DefaultClient.CloseIdleConnections()
		return runtime.NumGoroutine() <= base
	})
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s (goroutines %d)", what, runtime.NumGoroutine())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestEventsFeedClosedEndsStreamsAndRefusesNew(t *testing.T) {
	e := newEnv(t, envOpts{withFeed: true})
	ts := feedServer(t, e)
	_, s := open(t, ts, "", "")
	s.next(5 * time.Second)
	e.feed.Close()
	select {
	case _, ok := <-s.blocks:
		if ok {
			t.Fatal("unexpected block after close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stream did not end when the feed closed")
	}
	resp, s2 := open(t, ts, "", "")
	if s2 != nil {
		t.Fatal("stream admitted on a closed feed")
	}
	checkFull(t, resp)
}

func TestEventsWithoutFeedIs404(t *testing.T) {
	e := newEnv(t, envOpts{})
	rr := e.get("/demo/events")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rr.Code)
	}
}

func TestWriteSSEFraming(t *testing.T) {
	cases := []struct {
		name string
		in   []string // id, event, data
		want string
	}{
		{"normal", []string{"t.1", "", `{"a":1}`}, "id: t.1\ndata: {\"a\":1}\n\n"},
		{"reset", []string{"t.0", "reset", ""}, "id: t.0\nevent: reset\ndata: {}\n\n"},
		{"no id", []string{"", "", "x"}, "data: x\n\n"},
		{"multiline", []string{"", "", "a\nb\r\nc\rd"}, "data: a\ndata: b\ndata: c\ndata: d\n\n"},
		{"field injection", []string{"1\nevent: x", "", "y"}, "id: 1event: x\ndata: y\n\n"},
	}
	for _, c := range cases {
		var buf = new(strings.Builder)
		bb := newBuf()
		writeSSE(bb, msg(c.in))
		buf.WriteString(bb.String())
		if buf.String() != c.want {
			t.Errorf("%s: got %q, want %q", c.name, buf.String(), c.want)
		}
	}
}

func newBuf() *bytes.Buffer { return new(bytes.Buffer) }

func msg(in []string) feed.Message {
	m := feed.Message{ID: in[0], Event: in[1]}
	if in[2] != "" {
		m.Data = []byte(in[2])
	}
	return m
}
