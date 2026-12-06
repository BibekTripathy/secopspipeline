package githttp

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
)

// resettingPushes refuses everything the way a closed demo gate does.
type resettingPushes struct{ wrapped bool }

func (r resettingPushes) err() error {
	if r.wrapped {
		return fmt.Errorf("push: %w", gateway.ErrResetting)
	}
	return gateway.ErrResetting
}

func (r resettingPushes) Advertise(context.Context, string, io.Writer) error { return r.err() }
func (r resettingPushes) Receive(context.Context, auth.Identity, string, io.Reader, io.Writer) error {
	return r.err()
}

func TestResettingMapsTo503(t *testing.T) {
	const want = "demo is resetting; try again in a minute\n"
	for _, wrapped := range []bool{false, true} {
		s, _ := testServer(t)
		s.Pushes = resettingPushes{wrapped: wrapped}
		for name, req := range map[string]*http.Request{
			"info/refs":    httptest.NewRequest(http.MethodGet, "/acme/api.git/info/refs?service=git-receive-pack", nil),
			"receive-pack": httptest.NewRequest(http.MethodPost, "/acme/api.git/git-receive-pack", bytes.NewBufferString("packdata")),
		} {
			req.SetBasicAuth("token", "sqg_good")
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)
			if rr.Code != http.StatusServiceUnavailable {
				t.Errorf("%s (wrapped=%v): code = %d, want 503", name, wrapped, rr.Code)
			}
			if got := rr.Header().Get("Retry-After"); got != "60" {
				t.Errorf("%s: Retry-After = %q, want 60", name, got)
			}
			if rr.Body.String() != want {
				t.Errorf("%s: body = %q, want %q", name, rr.Body.String(), want)
			}
			if ct := rr.Header().Get("Content-Type"); ct == "application/x-git-receive-pack-advertisement" || ct == "application/x-git-receive-pack-result" {
				t.Errorf("%s: git content type %q on a refusal", name, ct)
			}
		}
	}
}
