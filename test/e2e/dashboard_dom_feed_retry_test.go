package e2e

// TestDashboardDOMRedactionFeedRecovers is the browser test of the landing
// page's live feed recovering from a refused event stream (web/scripts/
// dom-feed-retry.mjs). EventSource retries a network error by itself, but a
// response that is not 200 with text/event-stream (the 503 of a full feed, or a
// 502/503/530 from a proxy during a restart) makes it fail for good, so
// feed.js opens a new one after a delay. Its name starts with
// TestDashboardDOMRedaction so that CI's -run pattern runs it, under the same
// prerequisite rules as the other browser tests.
//
// serve runs in demo mode with demo.caps.feed_streams_per_ip: 1. This test
// holds that one stream of the browser's address open before the page loads,
// so the page gets a real 503. It frees the slot when the page says the feed is
// unavailable, then pushes while the page is open; see the script for the rest.

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestDashboardDOMRedactionFeedRecovers(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if why := domPrereq(root); why != "" {
		if os.Getenv("DASHBOARD_DOM_TEST") == "1" {
			t.Fatalf("DASHBOARD_DOM_TEST=1 but the browser test cannot run: %s", why)
		}
		t.Skipf("browser DOM test skipped: %s (set DASHBOARD_DOM_TEST=1 to make this a failure)", why)
	}

	f := newDemoServeFixtureWith(t, demoServeOptions{
		ShippedPolicy: true, TLSProxy: true,
		DemoExtra: "  caps:\n    feed_streams_per_ip: 1\n",
	})
	pushClean := func(name string) {
		t.Helper()
		w := demoWork(t, f, name, "Pat Visitor", "pat@example.com", "clean push "+name, map[string]string{name + ".txt": "hello " + name + "\n"})
		if out, err := proxyPush(f, f.Proxy.newVisitor(t), w, "try/"+name); err != nil {
			t.Fatalf("clean push %s: %v\n%s", name, err, out)
		}
	}
	const initial = 2
	for i := 0; i < initial; i++ {
		pushClean("before" + strconv.Itoa(i))
	}

	// Hold the browser's stream slot: the browser sends no X-Test-Visitor, so
	// the proxy treats it as defaultVisitor.
	holdCtx, release := context.WithCancel(context.Background())
	defer release()
	req, err := http.NewRequestWithContext(holdCtx, http.MethodGet, f.Proxy.URL+"/demo/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Test-Visitor", defaultVisitor)
	resp, err := f.Proxy.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the holding stream got %d, want 200", resp.StatusCode)
	}
	probe, err := http.NewRequest(http.MethodGet, f.Proxy.URL+"/demo/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	probe.Header.Set("X-Test-Visitor", defaultVisitor)
	pr, err := f.Proxy.srv.Client().Do(probe)
	if err != nil {
		t.Fatal(err)
	}
	pr.Body.Close()
	if pr.StatusCode != http.StatusServiceUnavailable || pr.Header.Get("Retry-After") != "30" {
		t.Fatalf("a second stream of the same visitor got %d (Retry-After %q), want 503 and 30", pr.StatusCode, pr.Header.Get("Retry-After"))
	}

	syncDir := filepath.Join(t.TempDir(), "sync")
	if err := os.Mkdir(syncDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", filepath.Join("web", "scripts", "dom-feed-retry.mjs"))
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		"PUBLIC_URL="+f.Proxy.URL,
		"SYNC_DIR="+syncDir,
		"RETRY_MS=800",
		"EXPECT_INITIAL="+strconv.Itoa(initial),
	)
	var stdout, stderr syncBuffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	scriptDone := false
	defer func() {
		if !scriptDone {
			cancel()
			<-exited
		}
	}()

	step := func(name string, act func()) {
		t.Helper()
		for {
			if _, err := os.Stat(filepath.Join(syncDir, "ready-"+name)); err == nil {
				break
			}
			select {
			case err := <-exited:
				scriptDone = true
				t.Fatalf("the browser script ended before step %q: %v\nstderr:\n%s", name, err, stderr.String())
			case <-time.After(50 * time.Millisecond):
			}
		}
		act()
		writeFile(t, filepath.Join(syncDir, name+"-done"), "")
	}
	step("release", func() { release() })
	step("push1", func() { pushClean("live1") })
	step("cut", func() { f.Proxy.srv.CloseClientConnections() })
	step("push2", func() { pushClean("live2") })

	runErr := <-exited
	scriptDone = true
	if runErr != nil {
		t.Fatalf("browser script failed: %v\nstdout:\n%s\nstderr:\n%s", runErr, stdout.String(), stderr.String())
	}
	t.Logf("browser script: %s", stdout.String())
}
