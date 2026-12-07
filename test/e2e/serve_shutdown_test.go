package e2e

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// blockingOSV is an OSV-style API whose answer is held back until the test
// lets it go, which makes a push's decision deterministically "in flight":
// the dependency scanner is waiting on it, inside the pre-receive hook's
// callback. Production code is untouched; the gateway is simply pointed at it
// with scan.dependencies.endpoint.
type blockingOSV struct {
	URL     string
	arrived chan struct{} // closed when the first query reaches the server
	release chan struct{} // close to let every waiting query be answered (cleanly)

	once sync.Once
	done chan struct{} // closed at test end so a never-released handler returns
	srv  *httptest.Server
}

func newBlockingOSV(t *testing.T) *blockingOSV {
	t.Helper()
	o := &blockingOSV{
		arrived: make(chan struct{}),
		release: make(chan struct{}),
		done:    make(chan struct{}),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []json.RawMessage `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		o.once.Do(func() { close(o.arrived) })
		select {
		case <-o.release:
		case <-r.Context().Done():
			return
		case <-o.done:
			return
		}
		// Everything is clean.
		results := make([]map[string]any, len(req.Queries))
		for i := range results {
			results[i] = map[string]any{}
		}
		json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	o.srv = httptest.NewServer(mux)
	o.URL = o.srv.URL
	t.Cleanup(func() {
		close(o.done)
		o.srv.Close()
	})
	return o
}

// Release lets every waiting and future query be answered.
func (o *blockingOSV) Release() { close(o.release) }

func (o *blockingOSV) WaitArrived(t *testing.T, f *ServeFixture) {
	t.Helper()
	select {
	case <-o.arrived:
	case <-time.After(20 * time.Second):
		t.Fatalf("the push never reached the dependency scanner\n%s", f.Logs())
	}
}

// shutdownScanFixture is a serve process whose dependency scanner asks osv,
// plus a work tree holding one commit with a (clean) lockfile to push.
func shutdownScanFixture(t *testing.T, osv *blockingOSV, topExtra string) (*ServeFixture, *WorkTree, string) {
	t.Helper()
	f := newServeFixtureWithOptions(t, serveOptions{
		Policy:    serveHoldPolicy,
		ScanExtra: "  dependencies:\n    enabled: true\n    endpoint: " + osv.URL + "\n    timeout: 60s\n",
		TopExtra:  topExtra,
	})
	wt := f.NewWorkTree(t)
	sha := wt.Commit(t, "add lockfile", map[string]string{
		"package-lock.json": `{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.21"}}}`,
	})
	return f, wt, sha
}

type pushResult struct {
	out string
	err error
}

// startPush pushes main in the background.
func startPush(wt *WorkTree) <-chan pushResult {
	ch := make(chan pushResult, 1)
	go func() {
		out, err := wt.Push("main")
		ch <- pushResult{out, err}
	}()
	return ch
}

// sigterm signals serve and returns the channel its exit status arrives on.
func (f *ServeFixture) sigterm(t *testing.T) <-chan error {
	t.Helper()
	proc, exited := f.proc, f.exited
	if err := proc.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	// From here the test owns the exit. If it fails before reaping serve, do
	// not leave the process behind (Kill on an exited process is harmless).
	f.proc, f.exited = nil, nil
	t.Cleanup(func() { _ = proc.Process.Kill() })
	return exited
}

func waitForLog(t *testing.T, f *ServeFixture, substr string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !strings.Contains(f.Logs(), substr) {
		if time.Now().After(deadline) {
			t.Fatalf("serve never logged %q within %v\n%s", substr, within, f.Logs())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// auditEntries reads the verdict of every entry in the serve process's
// audit log, with the time each was written.
func auditEntries(t *testing.T, f *ServeFixture) (verdicts []string, times []time.Time) {
	t.Helper()
	b, err := os.ReadFile(f.AuditPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		var e struct {
			Verdict string    `json:"verdict"`
			Time    time.Time `json:"time"`
		}
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		verdicts = append(verdicts, e.Verdict)
		times = append(times, e.Time)
	}
	return verdicts, times
}

var logTime = regexp.MustCompile(`(?m)^time=(\S+) level=\S+ msg="?gateway stopped`)

// SIGTERM while a push's decision is in flight must neither cancel the scan
// nor let serve exit: the push gets its real verdict, and "gateway stopped" is
// logged only after it.
func TestServeShutdownWaitsForInFlightPush(t *testing.T) {
	osv := newBlockingOSV(t)
	f, wt, sha := shutdownScanFixture(t, osv, "")

	push := startPush(wt)
	osv.WaitArrived(t, f)

	exited := f.sigterm(t)
	waitForLog(t, f, "shutting down; waiting for in-flight pushes", 2*time.Second)

	// The decision is still being made, so serve must still be running, and
	// the push must still be waiting for its answer.
	select {
	case err := <-exited:
		t.Fatalf("serve exited (%v) while a push was still being scanned\n%s", err, f.Logs())
	case r := <-push:
		t.Fatalf("push finished (%v) before its decision was released\n%s\n%s", r.err, r.out, f.Logs())
	case <-time.After(time.Second):
	}

	osv.Release()

	var r pushResult
	select {
	case r = <-push:
	case <-time.After(30 * time.Second):
		t.Fatalf("push never finished\n%s", f.Logs())
	}
	if r.err != nil {
		t.Fatalf("the in-flight push must still get its verdict (released), got %v\n%s\n%s", r.err, r.out, f.Logs())
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Errorf("serve exit status: %v, want 0\n%s", err, f.Logs())
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("serve did not exit after the push finished\n%s", f.Logs())
	}

	verdicts, times := auditEntries(t, f)
	if got, want := strings.Join(verdicts, ","), "release,forwarded"; got != want {
		t.Errorf("audit verdicts = %s, want %s\n%s", got, want, f.Logs())
	}
	if got := f.UpstreamRev("refs/heads/main"); got != sha {
		t.Errorf("upstream main = %q, want the pushed commit %s", got, sha)
	}
	if out := f.cli(t, "audit", "-verify"); !strings.Contains(out, "audit log intact") {
		t.Errorf("gateway audit -verify: %s", out)
	}

	logs := f.Logs()
	if strings.Contains(logs, "shutdown deadline reached") {
		t.Errorf("the deadline must not be reached when the push finishes in time\n%s", logs)
	}
	m := logTime.FindStringSubmatch(logs)
	if m == nil {
		t.Fatalf(`serve never logged "gateway stopped"`+"\n%s", logs)
	}
	stopped, err := time.Parse(time.RFC3339Nano, m[1])
	if err != nil {
		t.Fatalf("log time %q: %v", m[1], err)
	}
	for i, at := range times {
		if stopped.Before(at) {
			t.Errorf("gateway stopped (%s) was logged before audit entry %d (%s, %s)",
				stopped.Format(time.RFC3339Nano), i, verdicts[i], at.Format(time.RFC3339Nano))
		}
	}
	if strings.Index(logs, "shutting down; waiting for in-flight pushes") > strings.Index(logs, "gateway stopped") {
		t.Errorf("log order wrong\n%s", logs)
	}
}

// When the drain deadline passes, serve aborts the scan and exits at about the
// timeout. The push is not released: it is refused or fails, the audit chain
// still verifies, and the warning says what happened.
func TestServeShutdownDeadlineCutsOffInFlightPush(t *testing.T) {
	osv := newBlockingOSV(t) // never released: the decision cannot finish
	f, wt, _ := shutdownScanFixture(t, osv, "server:\n  shutdown_timeout: 1s\n")

	push := startPush(wt)
	osv.WaitArrived(t, f)

	start := time.Now()
	exited := f.sigterm(t)
	select {
	case err := <-exited:
		if err != nil {
			t.Errorf("serve exit status: %v, want 0\n%s", err, f.Logs())
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("serve did not exit within 15s of SIGTERM with shutdown_timeout 1s\n%s", f.Logs())
	}
	took := time.Since(start)
	if took < 900*time.Millisecond {
		t.Errorf("serve exited after %v: it did not wait for the 1s deadline", took)
	}
	if took > 6*time.Second {
		t.Errorf("serve took %v to exit with shutdown_timeout 1s", took)
	}

	logs := f.Logs()
	for _, want := range []string{
		"shutting down; waiting for in-flight pushes",
		"shutdown deadline reached; cutting off in-flight pushes",
		"in_flight=1",
		"shutdown_deadline_reached=true",
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("serve log has no %q\n%s", want, logs)
		}
	}
	if !strings.Contains(logs, "gateway stopped") {
		t.Errorf(`serve never logged "gateway stopped"`)
	}

	select {
	case r := <-push:
		if r.err == nil {
			t.Fatalf("a push cut off mid-scan must not succeed\n%s", r.out)
		}
		t.Logf("cut-off push failed as expected: %v\n%s", r.err, r.out)
	case <-time.After(15 * time.Second):
		t.Fatal("git push never returned after serve exited")
	}

	verdicts, _ := auditEntries(t, f)
	for _, v := range verdicts {
		if v == "release" || v == "forwarded" {
			t.Errorf("audit verdicts = %v: a cut-off push was recorded as %s", verdicts, v)
		}
	}
	t.Logf("audit verdicts after the cut-off: %v", verdicts)
	if got := f.UpstreamRev("refs/heads/main"); got != "" {
		t.Errorf("upstream main = %q, nothing may be forwarded", got)
	}
	if out := f.cli(t, "audit", "-verify"); !strings.Contains(out, "audit log intact") {
		t.Errorf("gateway audit -verify: %s", out)
	}
}
