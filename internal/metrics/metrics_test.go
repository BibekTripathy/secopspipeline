package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRendersVerdictsAndFindings(t *testing.T) {
	r := New()
	r.ObserveVerdict("block")
	r.ObserveVerdict("block")
	r.ObserveVerdict("release")
	r.ObserveFinding("secrets", "critical")
	r.ObserveSuppressed(3)
	r.ObserveScanner("secrets", 20*time.Millisecond, false)
	r.ObserveScanner("deps", 0, true)

	out := r.Render()
	for _, want := range []string{
		`gateway_pushes_total{verdict="block"} 2`,
		`gateway_pushes_total{verdict="release"} 1`,
		`gateway_findings_total{scanner="secrets",severity="critical"} 1`,
		`gateway_findings_suppressed_total 3`,
		`gateway_scanner_errors_total{scanner="deps"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestHistogramBucketsAreCumulative(t *testing.T) {
	r := New()
	r.ObserveScan(7 * time.Millisecond)   // falls in le=0.01 and above
	r.ObserveScan(300 * time.Millisecond) // falls in le=0.5 and above

	out := r.Render()
	// Prometheus histograms are cumulative: le="0.01" counts only the
	// first, le="1" counts both.
	if !strings.Contains(out, `gateway_scan_duration_seconds_bucket{le="0.01"} 1`) {
		t.Errorf("le=0.01 bucket wrong:\n%s", out)
	}
	if !strings.Contains(out, `gateway_scan_duration_seconds_bucket{le="1"} 2`) {
		t.Errorf("le=1 bucket wrong:\n%s", out)
	}
	if !strings.Contains(out, `gateway_scan_duration_seconds_count 2`) {
		t.Errorf("count wrong:\n%s", out)
	}
}

func TestHeldGauge(t *testing.T) {
	r := New()
	r.SetHeldGauge(func() int { return 4 })
	if !strings.Contains(r.Render(), "gateway_held_pushes 4") {
		t.Error("held gauge not rendered")
	}
}

func TestHandlerServesExpositionFormat(t *testing.T) {
	r := New()
	r.ObserveVerdict("release")

	rr := httptest.NewRecorder()
	r.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))

	if rr.Code != http.StatusOK {
		t.Fatalf("code = %d", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("content type = %q", ct)
	}
	if !strings.Contains(rr.Body.String(), "# TYPE gateway_pushes_total counter") {
		t.Errorf("missing TYPE line:\n%s", rr.Body.String())
	}
}

// TestConcurrentObservations: every scan path is concurrent, so the
// registry must be too.
func TestConcurrentObservations(t *testing.T) {
	r := New()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.ObserveVerdict("release")
			r.ObserveScan(time.Millisecond)
			r.ObserveFinding("secrets", "high")
			r.ObserveScanner("secrets", time.Millisecond, false)
			_ = r.Render()
		}()
	}
	wg.Wait()

	if !strings.Contains(r.Render(), "gateway_scan_duration_seconds_count 50") {
		t.Error("lost observations under concurrency")
	}
}

func TestRendersForwardOutcomes(t *testing.T) {
	r := New()
	r.ObserveForward("ok")
	r.ObserveForward("ok")
	r.ObserveForward("failed")

	out := r.Render()
	for _, want := range []string{
		`secops_forward_total{result="ok"} 2`,
		`secops_forward_total{result="failed"} 1`,
		`secops_forward_total{result="abandoned"} 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestRendersForwardPendingGauge(t *testing.T) {
	r := New()
	if strings.Contains(r.Render(), "secops_forward_pending") {
		t.Error("gauge rendered before a source was set")
	}
	r.SetForwardGauge(func() int { return 4 })
	if out := r.Render(); !strings.Contains(out, "secops_forward_pending 4") {
		t.Errorf("missing gauge in:\n%s", out)
	}
}

func TestRendersSkippedContent(t *testing.T) {
	r := New()
	r.ObserveSkipped("secrets", "binary")
	r.ObserveSkipped("secrets", "binary")
	r.ObserveSkipped("secrets", "too-large")
	r.ObserveSkipped("iac", "too-large")
	r.ObserveSkipped("deps", "unparseable")
	r.ObserveSkipped("secrets", "")
	r.ObserveSkipped("", "binary")

	out := r.Render()
	for _, want := range []string{
		`gateway_scan_skipped_total{scanner="secrets",reason="binary"} 2`,
		`gateway_scan_skipped_total{scanner="secrets",reason="too-large"} 1`,
		`gateway_scan_skipped_total{scanner="iac",reason="too-large"} 1`,
		`gateway_scan_skipped_total{scanner="deps",reason="unparseable"} 1`,
		`gateway_scan_skipped_total{scanner="secrets",reason="unknown"} 1`,
		`gateway_scan_skipped_total{scanner="unknown",reason="binary"} 1`,
		// Present from the start, so an alert on the series never sees it
		// appear for the first time.
		`gateway_scan_skipped_total{scanner="secrets",reason="skipped-extension"} 0`,
		`gateway_scan_skipped_total{scanner="iac",reason="binary"} 0`,
		`gateway_scan_skipped_total{scanner="deps",reason="too-large"} 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// The pre-scanner-label form must be gone: a dashboard still keyed on
	// reason alone would silently sum nothing.
	if strings.Contains(out, `gateway_scan_skipped_total{reason=`) {
		t.Errorf("series without a scanner label rendered:\n%s", out)
	}
}

func TestSnapshotCopiesVerdictCounts(t *testing.T) {
	r := New()
	r.ObserveVerdict("release")
	r.ObserveVerdict("release")
	r.ObserveVerdict("hold")

	snap := r.Snapshot()
	if snap.Verdicts["release"] != 2 || snap.Verdicts["hold"] != 1 || snap.Verdicts["block"] != 0 {
		t.Errorf("verdicts = %v", snap.Verdicts)
	}
	if snap.StartedAt.IsZero() {
		t.Error("start time missing")
	}
	// The snapshot is a copy: later pushes and edits do not alias it.
	snap.Verdicts["release"] = 99
	r.ObserveVerdict("block")
	if again := r.Snapshot(); again.Verdicts["release"] != 2 || again.Verdicts["block"] != 1 {
		t.Errorf("registry changed through a snapshot: %v", again.Verdicts)
	}
}

func TestAuthLimitMetricsSeededAndCounted(t *testing.T) {
	r := New()
	out := r.Render()
	for _, want := range []string{
		"# HELP gateway_dashboard_login_failures_total",
		"# TYPE gateway_dashboard_login_failures_total counter",
		`gateway_dashboard_login_failures_total{reason="invalid_token"} 0`,
		`gateway_dashboard_login_failures_total{reason="missing_scope"} 0`,
		"# TYPE gateway_auth_rate_limited_total counter",
		`gateway_auth_rate_limited_total{listener="dashboard",scope="ip"} 0`,
		`gateway_auth_rate_limited_total{listener="dashboard",scope="global"} 0`,
		`gateway_auth_rate_limited_total{listener="git",scope="ip"} 0`,
		`gateway_auth_rate_limited_total{listener="git",scope="global"} 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing seeded line %q in:\n%s", want, out)
		}
	}

	r.ObserveLoginFailure("invalid_token")
	r.ObserveLoginFailure("invalid_token")
	r.ObserveLoginFailure("missing_scope")
	r.ObserveAuthLimited("dashboard", "ip")
	r.ObserveAuthLimited("git", "global")
	r.ObserveAuthLimited("git", "global")
	out = r.Render()
	for _, want := range []string{
		`gateway_dashboard_login_failures_total{reason="invalid_token"} 2`,
		`gateway_dashboard_login_failures_total{reason="missing_scope"} 1`,
		`gateway_auth_rate_limited_total{listener="dashboard",scope="ip"} 1`,
		`gateway_auth_rate_limited_total{listener="git",scope="global"} 2`,
		`gateway_auth_rate_limited_total{listener="dashboard",scope="global"} 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}
