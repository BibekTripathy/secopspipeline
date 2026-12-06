package githttp

import (
	"errors"
	"io"
	"math"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// ErrBodyTooLarge is returned by the request body reader once a push exceeds
// Server.MaxBodyBytes. It is an error rather than an early EOF so that a
// truncated pack is never mistaken for a complete one.
var ErrBodyTooLarge = errors.New("push exceeds the size limit")

// limitedReader passes through at most max bytes and then fails with
// ErrBodyTooLarge. It reads one byte past max to tell "exactly max" (fine)
// from "more than max" (rejected), and never hands the caller more than max.
type limitedReader struct {
	r       io.Reader
	max     int64
	total   int64
	tripped *atomic.Bool // shared by every layer and the lazyWriter; set from exec goroutines, so atomic
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.total > l.max {
		return 0, ErrBodyTooLarge
	}
	if int64(len(p)) > l.max-l.total+1 {
		p = p[:l.max-l.total+1]
	}
	n, err := l.r.Read(p)
	l.total += int64(n)
	if l.total > l.max {
		l.tripped.Store(true)
		return n - int(l.total-l.max), ErrBodyTooLarge
	}
	return n, err
}

// lazyWriter delays the git response headers and the 200 status until the
// first byte is written. git receive-pack writes nothing until it has read the
// whole request, so an oversized push can still be answered with a real 413.
type lazyWriter struct {
	http.ResponseWriter
	contentType string
	sent        bool
	tripped     *atomic.Bool
}

func (w *lazyWriter) start() {
	if !w.sent {
		w.sent = true
		setGitHeaders(w.ResponseWriter, w.contentType)
	}
}

// Once the size limit has tripped before any header went out, output is
// discarded: receive-pack reports the truncated pack after we cut it off, and
// letting that through would send 200 and hide the real answer, 413.
func (w *lazyWriter) Write(p []byte) (int, error) {
	if !w.sent && w.tripped != nil && w.tripped.Load() {
		return len(p), nil
	}
	w.start()
	return w.ResponseWriter.Write(p)
}

func (w *lazyWriter) Flush() {
	if !w.sent && w.tripped != nil && w.tripped.Load() {
		return
	}
	w.start()
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *lazyWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// maxBuckets is the map size above which idle buckets are swept.
const maxBuckets = 1024

type bucket struct {
	tokens float64
	last   time.Time
}

// rateLimiter is a per-user token bucket: perMinute tokens refill steadily,
// up to burst, and each push costs one.
type rateLimiter struct {
	perMinute int
	burst     int

	mu      sync.Mutex
	buckets map[string]*bucket
}

func newRateLimiter(perMinute, burst int) *rateLimiter {
	if burst <= 0 {
		burst = perMinute
	}
	return &rateLimiter{perMinute: perMinute, burst: burst, buckets: map[string]*bucket{}}
}

// refill brings b up to date at now.
func (l *rateLimiter) refill(b *bucket, now time.Time) {
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = math.Min(float64(l.burst), b.tokens+elapsed*float64(l.perMinute)/60)
		b.last = now
	}
}

// allow takes a token for user. When none is left it reports how long until
// one is available.
func (l *rateLimiter) allow(user string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.buckets) > maxBuckets {
		l.sweep(now)
	}
	b, ok := l.buckets[user]
	if !ok {
		b = &bucket{tokens: float64(l.burst), last: now}
		l.buckets[user] = b
	}
	l.refill(b, now)
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	secs := (1 - b.tokens) * 60 / float64(l.perMinute)
	return false, time.Duration(math.Ceil(secs)) * time.Second
}

// reset forgets every bucket, so every key starts full again.
func (l *rateLimiter) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buckets = map[string]*bucket{}
}

// sweep drops buckets that have refilled completely: a full bucket is
// indistinguishable from a user we have never seen, so forgetting it is free
// and keeps the map from growing with every user ever seen.
func (l *rateLimiter) sweep(now time.Time) {
	for user, b := range l.buckets {
		l.refill(b, now)
		if b.tokens >= float64(l.burst) {
			delete(l.buckets, user)
		}
	}
}
