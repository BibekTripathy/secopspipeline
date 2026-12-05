package dashboard

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

func TestExpire(t *testing.T) {
	d := newDataFixture(t, 0)
	d.mainHold()
	rita := d.as("rita", nil)

	rr := rita.post("/api/holds/p1/expire", note("abandoned branch"))
	var res map[string]string
	decode(t, rr, &res)
	if rr.Code != http.StatusOK || res["status"] != "expired" || res["message"] != "expired; nothing was forwarded" {
		t.Fatalf("expire = %d %s", rr.Code, rr.Body)
	}
	if d.holdState("p1") != store.HeldExpired {
		t.Error("hold not expired")
	}
	var detail struct {
		ResolvedBy *string `json:"resolved_by"`
		Note       *string `json:"resolution_note"`
	}
	decode(t, rita.get("/api/holds/p1"), &detail)
	if detail.ResolvedBy == nil || *detail.ResolvedBy != "rita" || detail.Note == nil || *detail.Note != "abandoned branch" {
		t.Errorf("resolved detail = %+v", detail)
	}
	es := d.auditEntries()
	if len(es) != 1 || es[0].Verdict != "expired" || es[0].Actor != "rita" || es[0].PushID != "p1" {
		t.Fatalf("audit = %+v", es)
	}
	reasons := strings.Join(es[0].Reasons, "|")
	if !strings.Contains(reasons, "note: abandoned branch") || !strings.Contains(reasons, "via: dashboard token "+rita.id) {
		t.Errorf("reasons = %q", reasons)
	}
	if _, err := os.Stat(d.quar); !os.IsNotExist(err) {
		t.Errorf("quarantine not removed: %v", err)
	}
	if d.pushedUpstream("refs/heads/main") {
		t.Error("an expired push reached upstream")
	}

	rr = rita.post("/api/holds/p1/expire", note("again"))
	decode(t, rr, &res)
	if rr.Code != http.StatusOK || res["status"] != "already_expired" || res["message"] == "" {
		t.Errorf("second expire = %d %s", rr.Code, rr.Body)
	}
	if n := len(d.auditEntries()); n != 1 {
		t.Errorf("second expire changed the audit log: %d entries", n)
	}
}

func TestExpireResolvedHoldIs409(t *testing.T) {
	for _, verb := range []string{"approve", "reject"} {
		t.Run(verb, func(t *testing.T) {
			d := newDataFixture(t, 0)
			d.mainHold()
			rita := d.as("rita", nil)
			if rr := rita.post("/api/holds/p1/"+verb, note("ok")); rr.Code >= 300 {
				t.Fatalf("%s = %d: %s", verb, rr.Code, rr.Body)
			}
			before, state := len(d.auditEntries()), d.holdState("p1")
			rr := rita.post("/api/holds/p1/expire", note("too late"))
			if rr.Code != http.StatusConflict || errorOf(t, rr) != "this push has already been approved or rejected" {
				t.Errorf("expire = %d %s, want 409", rr.Code, rr.Body)
			}
			if len(d.auditEntries()) != before || d.holdState("p1") != state {
				t.Error("a refused expire changed state")
			}
		})
	}
}

func TestExpireRequestGuards(t *testing.T) {
	d := newDataFixture(t, 0)
	d.mainHold()
	rita := d.as("rita", nil)
	path := "/api/holds/p1/expire"
	origin := withOrigin("http://" + testHost)
	cases := []struct {
		name string
		code int
		want int
	}{
		{"no csrf", d.do("POST", path, note("x"), withCookie(rita.cookie), jsonCT, origin).Code, http.StatusForbidden},
		{"wrong csrf", d.do("POST", path, note("x"), withCookie(rita.cookie), withCSRF("wrong"), jsonCT, origin).Code, http.StatusForbidden},
		{"bad origin", d.do("POST", path, note("x"), withCookie(rita.cookie), withCSRF(rita.csrf), jsonCT, withOrigin("http://evil.example")).Code, http.StatusForbidden},
		{"no origin", d.do("POST", path, note("x"), withCookie(rita.cookie), withCSRF(rita.csrf), jsonCT).Code, http.StatusForbidden},
		{"no session", d.do("POST", path, note("x"), withCSRF(rita.csrf), jsonCT, origin).Code, http.StatusUnauthorized},
		{"wrong content type", rita.post(path, note("x"), func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }).Code, http.StatusUnsupportedMediaType},
	}
	for _, c := range cases {
		if c.code != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.code, c.want)
		}
	}
	if d.holdState("p1") != store.HeldPending || len(d.auditEntries()) != 0 {
		t.Error("a refused request changed state")
	}
}

func TestExpireOutsideTheAllowlistIs404(t *testing.T) {
	d := newDataFixture(t, 0)
	d.mainHold()
	ron := d.as("ron", []string{"docs/*"})
	unknown := ron.post("/api/holds/nope/expire", note("x"))
	hidden := ron.post("/api/holds/p1/expire", note("x"))
	if unknown.Code != http.StatusNotFound || hidden.Code != http.StatusNotFound || hidden.Body.String() != unknown.Body.String() {
		t.Errorf("hidden = %d %q, unknown = %d %q", hidden.Code, hidden.Body, unknown.Code, unknown.Body)
	}
	if d.holdState("p1") != store.HeldPending || len(d.auditEntries()) != 0 {
		t.Error("a hidden hold was expired")
	}
}

func TestExpireNoteErrors(t *testing.T) {
	cases := []struct{ name, note, code string }{
		{"required", "  \n", codeNoteRequired},
		{"too long", strings.Repeat("a", 2001), codeNoteTooLong},
		{"secret", "oops " + fakeAWSKey, codeNoteContainsSecret},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newDataFixture(t, 0)
			d.mainHold()
			rr := d.as("rita", nil).post("/api/holds/p1/expire", note(c.note))
			if rr.Code != http.StatusBadRequest || codeOf(t, rr.Body.Bytes()) != c.code {
				t.Fatalf("expire = %d %s, want 400 %s", rr.Code, rr.Body, c.code)
			}
			if strings.Contains(rr.Body.String(), fakeAWSKey) {
				t.Error("response contains the raw credential")
			}
			if d.holdState("p1") != store.HeldPending || len(d.auditEntries()) != 0 {
				t.Error("a bad note changed state")
			}
			if _, err := os.Stat(d.quar); err != nil {
				t.Errorf("quarantine removed: %v", err)
			}
		})
	}
}

func TestExpireFailsClosedWhenAuditIsUnavailable(t *testing.T) {
	d := newDataFixture(t, 0)
	d.mainHold()
	rita := d.as("rita", nil)
	if err := d.auditLog.Close(); err != nil {
		t.Fatal(err)
	}
	rr := rita.post("/api/holds/p1/expire", note("ok"))
	if rr.Code != http.StatusServiceUnavailable || errorOf(t, rr) != "audit log unavailable; nothing changed" {
		t.Errorf("expire = %d %s, want 503", rr.Code, rr.Body)
	}
	if d.holdState("p1") != store.HeldPending {
		t.Error("the hold must stay pending")
	}
	if _, err := os.Stat(d.quar); err != nil {
		t.Errorf("quarantine removed: %v", err)
	}
}
