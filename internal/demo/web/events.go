package web

import (
	"bytes"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
	"github.com/BibekTripathy/SecOpsPipeline/internal/demo/feed"
)

// Defaults for the live-feed caps, used when the handler's config leaves them
// unset (config validation guarantees positive values in demo mode).
const (
	defaultFeedMaxStreams = 100
	defaultFeedPerIP      = 3
	defaultFeedHeartbeat  = 15 * time.Second
	feedRetryMillis       = 5000
	feedFullText          = "live feed is full, try again shortly"
)

// admission bounds open event streams: in total, and per client key (the
// salted visitor key in demo mode, never a raw address).
type admission struct {
	max, perKey int
	mu          sync.Mutex
	total       int
	byKey       map[string]int
}

func newAdmission(max, perKey int) *admission {
	return &admission{max: max, perKey: perKey, byKey: map[string]int{}}
}

// acquire takes a slot for key; the returned release must be called exactly
// once. ok is false, and nothing is held, when either cap is reached.
func (a *admission) acquire(key string) (release func(), ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.total >= a.max || a.byKey[key] >= a.perKey {
		return nil, false
	}
	a.total++
	a.byKey[key]++
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			a.total--
			if a.byKey[key]--; a.byKey[key] <= 0 {
				delete(a.byKey, key)
			}
		})
	}, true
}

// full answers a refused connection. The usual security headers are already
// on w (ServeHTTP sets them first).
func (h *Handler) feedFull(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "30")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte(feedFullText + "\n"))
}

// events serves GET /demo/events: the live, redacted verdict feed as
// server-sent events.
//
// Cache-Control is no-cache, replacing the public pages' no-store: that is
// what EventSource streams are conventionally served with, and a stream is
// never stored either way. The CSP and the other security headers stay.
func (h *Handler) events(w http.ResponseWriter, r *http.Request) {
	info := clientip.From(r)
	release, ok := h.admit.acquire(info.LimitKey())
	if !ok {
		h.feedFull(w)
		return
	}
	defer release()

	rc := http.NewResponseController(w)
	// The server may have a write timeout; a stream must outlive it.
	if err := rc.SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		h.log.Error("live feed: cannot clear the write deadline", "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	// Find out before the status line goes out whether anything below can
	// flush: a stream that cannot would sit in a buffer, so refuse it plainly.
	if !canFlush(w) {
		h.log.Error("live feed: the response writer cannot flush")
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	sub, err := h.o.Feed.Subscribe(r.Header.Get("Last-Event-ID"))
	if err != nil { // feed.ErrClosed: shutting down
		h.feedFull(w)
		return
	}
	defer sub.Unsubscribe()

	hd := w.Header()
	hd.Set("Content-Type", "text/event-stream; charset=utf-8")
	hd.Set("Cache-Control", "no-cache")
	hd.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	var buf bytes.Buffer
	buf.WriteString("retry: ")
	buf.WriteString(strconv.Itoa(feedRetryMillis))
	buf.WriteString("\n\n")
	for _, m := range sub.Replay() {
		writeSSE(&buf, m)
	}
	if _, err := w.Write(buf.Bytes()); err != nil {
		return
	}
	if err := rc.Flush(); err != nil {
		// The status line is already out, so all that is left is to stop.
		h.log.Error("live feed: first flush failed", "error", err)
		return
	}

	h.log.Debug("live feed stream started", info.LogAttrs()...)
	defer h.log.Debug("live feed stream ended", info.LogAttrs()...)

	tick := time.NewTicker(h.o.FeedHeartbeat)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case m, ok := <-sub.C():
			if !ok { // dropped for lagging, or the feed closed
				return
			}
			buf.Reset()
			writeSSE(&buf, m)
			if _, err := w.Write(buf.Bytes()); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		case <-tick.C:
			if _, err := w.Write([]byte(": hb\n\n")); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		}
	}
}

// writeSSE frames one message: id, event (reset only), data lines, blank line.
// A reset carries "{}" because EventSource only dispatches an event that has a
// data line. Data holding a line break is split into several data lines, so a
// payload can never end the event early or inject a field.
func writeSSE(b *bytes.Buffer, m feed.Message) {
	if m.ID != "" {
		b.WriteString("id: ")
		b.WriteString(oneLine(m.ID))
		b.WriteByte('\n')
	}
	if m.Event != "" {
		b.WriteString("event: ")
		b.WriteString(oneLine(m.Event))
		b.WriteByte('\n')
	}
	data := m.Data
	if len(data) == 0 {
		data = []byte("{}")
	}
	start := 0
	for i := 0; i <= len(data); i++ {
		if i < len(data) && data[i] != '\n' && data[i] != '\r' {
			continue
		}
		b.WriteString("data: ")
		b.Write(data[start:i])
		b.WriteByte('\n')
		if i < len(data) && data[i] == '\r' && i+1 < len(data) && data[i+1] == '\n' {
			i++
		}
		start = i + 1
	}
	b.WriteByte('\n')
}

// oneLine drops line breaks from a field value.
func oneLine(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}

// canFlush reports whether w, or a writer it wraps through Unwrap, can flush,
// the same walk http.ResponseController does.
func canFlush(w http.ResponseWriter) bool {
	for {
		switch w.(type) {
		case interface{ FlushError() error }, http.Flusher:
			return true
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return false
		}
		w = u.Unwrap()
	}
}
