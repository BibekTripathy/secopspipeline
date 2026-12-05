// Package metrics exposes the gateway's counters in Prometheus text
// format.
//
// The exposition format is written directly rather than pulling in the
// client library. The gateway publishes a handful of series, the format
// is a stable and simple contract, and a security tool in the push path
// is a poor place to add a dependency tree for the sake of six metrics.
package metrics

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Buckets are the scan-duration histogram boundaries, in seconds. They
// are chosen around the measured numbers: most pushes land in single
// digit milliseconds, and anything past a few seconds is worth seeing.
var Buckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

// Registry holds the gateway's metrics.
type Registry struct {
	mu sync.RWMutex

	pushesTotal   map[string]uint64 // verdict -> count
	scannerErrors map[string]uint64 // scanner -> count
	findings      map[string]uint64 // scanner|severity -> count
	suppressed    uint64
	skipped       map[string]uint64 // scanner|reason -> count
	forwards      map[string]uint64 // result -> count
	heldPending   func() int
	forwardQueue  func() int
	loginFailures map[string]uint64 // reason -> count
	authLimited   map[string]uint64 // listener|scope -> count

	scanCounts  []uint64
	scanSum     float64
	scanTotal   uint64
	scannerTime map[string]float64 // scanner -> seconds
	startedAt   time.Time
}

func New() *Registry {
	return &Registry{
		pushesTotal:   map[string]uint64{},
		scannerErrors: map[string]uint64{},
		findings:      map[string]uint64{},
		skipped:       seedSkipped(),
		forwards:      map[string]uint64{"ok": 0, "failed": 0, "abandoned": 0},
		scannerTime:   map[string]float64{},
		loginFailures: map[string]uint64{"invalid_token": 0, "missing_scope": 0},
		authLimited:   seedAuthLimited(),
		scanCounts:    make([]uint64, len(Buckets)+1),
		startedAt:     time.Now(),
	}
}

// ObserveVerdict records one push outcome.
func (r *Registry) ObserveVerdict(verdict string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pushesTotal[verdict]++
}

// Snapshot is a point-in-time copy of the counters a status page needs.
type Snapshot struct {
	// Verdicts counts pushes by final verdict string ("release", "block",
	// "hold") since StartedAt.
	Verdicts  map[string]uint64
	StartedAt time.Time
}

// Snapshot copies the verdict counters and start time under the read lock, so
// callers never touch the registry's maps.
func (r *Registry) Snapshot() Snapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	v := make(map[string]uint64, len(r.pushesTotal))
	for k, n := range r.pushesTotal {
		v[k] = n
	}
	return Snapshot{Verdicts: v, StartedAt: r.startedAt}
}

// ObserveScan records how long a push took to scan.
func (r *Registry) ObserveScan(d time.Duration) {
	seconds := d.Seconds()

	r.mu.Lock()
	defer r.mu.Unlock()
	r.scanTotal++
	r.scanSum += seconds
	// Cumulative buckets: every bucket at or above the value counts it.
	idx := sort.SearchFloat64s(Buckets, seconds)
	for i := idx; i < len(r.scanCounts); i++ {
		r.scanCounts[i]++
	}
}

// ObserveScanner records one plugin's time and any failure.
func (r *Registry) ObserveScanner(name string, d time.Duration, failed bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.scannerTime[name] += d.Seconds()
	if failed {
		r.scannerErrors[name]++
	}
}

// ObserveFinding records one reported finding.
func (r *Registry) ObserveFinding(scanner, severity string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.findings[scanner+"|"+severity]++
}

// ObserveSuppressed records a finding waived by the baseline, so a
// growing baseline is visible rather than silent.
func (r *Registry) ObserveSuppressed(n int) {
	if n <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.suppressed += uint64(n)
}

// skipReasons lists the reasons each scanner reports, so every series
// exists from the start and an alert on one never sees it appear late. The
// strings are the scanners' own Reason* constants; metrics does not import
// scanners.
var skipReasons = map[string][]string{
	"secrets": {"binary", "too-large", "skipped-extension"},
	"iac":     {"binary", "too-large"},
	"deps":    {"too-large", "unparseable"},
}

func seedSkipped() map[string]uint64 {
	m := map[string]uint64{}
	for scanner, reasons := range skipReasons {
		for _, reason := range reasons {
			m[scanner+"|"+reason] = 0
		}
	}
	return m
}

// ObserveSkipped records one file (or commit message) a scanner did not
// fully check, by scanner ("secrets", "iac", "deps") and reason (for example
// "binary", "too-large" or "unparseable"). A skip is the place a problem can
// hide, so the rate is worth alerting on.
func (r *Registry) ObserveSkipped(scanner, reason string) {
	if scanner == "" {
		scanner = "unknown"
	}
	if reason == "" {
		reason = "unknown"
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.skipped[scanner+"|"+reason]++
}

func seedAuthLimited() map[string]uint64 {
	m := map[string]uint64{}
	for _, l := range []string{"dashboard", "git"} {
		for _, sc := range []string{"ip", "global"} {
			m[l+"|"+sc] = 0
		}
	}
	return m
}

// ObserveLoginFailure records one refused dashboard login. reason is a fixed
// label ("invalid_token", "missing_scope"), never anything the client sent.
func (r *Registry) ObserveLoginFailure(reason string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.loginFailures[reason]++
}

// ObserveAuthLimited records one request refused by an auth rate limiter.
// listener is "dashboard" or "git" and scope is "ip" or "global"; an address
// is never a label.
func (r *Registry) ObserveAuthLimited(listener, scope string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.authLimited[listener+"|"+scope]++
}

// ObserveForward records the outcome of forwarding one ref upstream:
// "ok", "failed" (will be retried) or "abandoned" (will not).
func (r *Registry) ObserveForward(result string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.forwards[result]++
}

// SetHeldGauge supplies a function returning the pending review count.
func (r *Registry) SetHeldGauge(f func() int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.heldPending = f
}

// SetForwardGauge supplies a function returning how many released pushes
// are still waiting to be accepted upstream.
func (r *Registry) SetForwardGauge(f func() int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.forwardQueue = f
}

// Handler serves the metrics endpoint.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Write([]byte(r.Render()))
	})
}

// Render writes the exposition text.
func (r *Registry) Render() string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var b strings.Builder

	writeHeader(&b, "gateway_pushes_total", "counter", "Pushes by final verdict.")
	for _, verdict := range sortedKeys(r.pushesTotal) {
		fmt.Fprintf(&b, "gateway_pushes_total{verdict=%q} %d\n", verdict, r.pushesTotal[verdict])
	}

	writeHeader(&b, "gateway_findings_total", "counter", "Reported findings by scanner and severity.")
	for _, key := range sortedKeys(r.findings) {
		scanner, severity, _ := strings.Cut(key, "|")
		fmt.Fprintf(&b, "gateway_findings_total{scanner=%q,severity=%q} %d\n",
			scanner, severity, r.findings[key])
	}

	writeHeader(&b, "gateway_findings_suppressed_total", "counter", "Findings waived by the baseline.")
	fmt.Fprintf(&b, "gateway_findings_suppressed_total %d\n", r.suppressed)

	writeHeader(&b, "gateway_scan_skipped_total", "counter", "Content a scanner did not fully check, by scanner and reason.")
	for _, key := range sortedKeys(r.skipped) {
		scanner, reason, _ := strings.Cut(key, "|")
		fmt.Fprintf(&b, "gateway_scan_skipped_total{scanner=%q,reason=%q} %d\n",
			scanner, reason, r.skipped[key])
	}

	writeHeader(&b, "gateway_scanner_errors_total", "counter", "Scanner plugin failures.")
	for _, name := range sortedKeys(r.scannerErrors) {
		fmt.Fprintf(&b, "gateway_scanner_errors_total{scanner=%q} %d\n", name, r.scannerErrors[name])
	}

	writeHeader(&b, "gateway_scanner_seconds_total", "counter", "Cumulative time per scanner plugin.")
	for _, name := range sortedKeysFloat(r.scannerTime) {
		fmt.Fprintf(&b, "gateway_scanner_seconds_total{scanner=%q} %g\n", name, r.scannerTime[name])
	}

	writeHeader(&b, "gateway_scan_duration_seconds", "histogram", "Time to scan one push.")
	for i, bound := range Buckets {
		fmt.Fprintf(&b, "gateway_scan_duration_seconds_bucket{le=\"%g\"} %d\n", bound, r.scanCounts[i])
	}
	fmt.Fprintf(&b, "gateway_scan_duration_seconds_bucket{le=\"+Inf\"} %d\n", r.scanTotal)
	fmt.Fprintf(&b, "gateway_scan_duration_seconds_sum %g\n", r.scanSum)
	fmt.Fprintf(&b, "gateway_scan_duration_seconds_count %d\n", r.scanTotal)

	writeHeader(&b, "secops_forward_total", "counter", "Refs forwarded upstream, by outcome.")
	for _, result := range sortedKeys(r.forwards) {
		fmt.Fprintf(&b, "secops_forward_total{result=%q} %d\n", result, r.forwards[result])
	}

	writeHeader(&b, "gateway_dashboard_login_failures_total", "counter", "Refused dashboard logins, by reason.")
	for _, reason := range sortedKeys(r.loginFailures) {
		fmt.Fprintf(&b, "gateway_dashboard_login_failures_total{reason=%q} %d\n", reason, r.loginFailures[reason])
	}

	writeHeader(&b, "gateway_auth_rate_limited_total", "counter", "Requests refused by the failed-auth rate limiter, by listener and scope.")
	for _, key := range sortedKeys(r.authLimited) {
		listener, scope, _ := strings.Cut(key, "|")
		fmt.Fprintf(&b, "gateway_auth_rate_limited_total{listener=%q,scope=%q} %d\n", listener, scope, r.authLimited[key])
	}

	if r.heldPending != nil {
		writeHeader(&b, "gateway_held_pushes", "gauge", "Pushes awaiting review.")
		fmt.Fprintf(&b, "gateway_held_pushes %d\n", r.heldPending())
	}

	if r.forwardQueue != nil {
		writeHeader(&b, "secops_forward_pending", "gauge", "Released pushes not yet accepted upstream.")
		fmt.Fprintf(&b, "secops_forward_pending %d\n", r.forwardQueue())
	}

	writeHeader(&b, "gateway_uptime_seconds", "gauge", "Seconds since the gateway started.")
	fmt.Fprintf(&b, "gateway_uptime_seconds %g\n", time.Since(r.startedAt).Seconds())

	return b.String()
}

func writeHeader(b *strings.Builder, name, typ, help string) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
}

func sortedKeys(m map[string]uint64) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedKeysFloat(m map[string]float64) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
