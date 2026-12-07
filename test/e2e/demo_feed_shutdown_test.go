package e2e

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"
)

// An open /demo/events stream never ends by itself, and the public server's
// graceful Shutdown waits for open connections for up to 30s. serve must close
// the feed first, so a SIGTERM with a stream open still exits promptly.
func TestDemoServeShutsDownPromptlyWithAnOpenEventStream(t *testing.T) {
	f := newDemoServeFixture(t)

	resp, err := http.Get(fmt.Sprintf("http://%s/demo/events", f.GitAddr))
	if err != nil {
		t.Fatalf("GET /demo/events: %v\n%s", err, f.Logs())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("GET /demo/events = %d %q\n%s", resp.StatusCode, resp.Header.Get("Content-Type"), f.Logs())
	}
	br := bufio.NewReader(resp.Body)
	if l, err := br.ReadString('\n'); err != nil || l != "retry: 5000\n" {
		t.Fatalf("first line = %q, %v", l, err)
	}

	start := time.Now()
	if err := f.proc.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.exited:
	case <-time.After(15 * time.Second):
		t.Fatalf("serve did not exit within 15s of SIGTERM with a stream open\n%s", f.Logs())
	}
	f.proc, f.exited = nil, nil // reaped
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("shutdown took %v, want well under the 30s shutdown timeout", d)
	}
	// serve closed the stream itself (a clean end of the chunked body, io.EOF)
	// rather than leaving it to die with the process (a reset).
	var rerr error
	for rerr == nil {
		_, rerr = br.ReadString('\n')
	}
	if rerr != io.EOF {
		t.Errorf("stream ended with %v, want a clean io.EOF from the feed closing", rerr)
	}
}
