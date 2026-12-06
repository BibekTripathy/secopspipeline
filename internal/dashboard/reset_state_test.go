package dashboard

import (
	"net/http"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
)

// A demo reset replaces the audit chain under the running server. ResetState
// must end every session and make the overview and audit views describe the
// new chain only, with the chain reported intact.
func TestResetStateEndsSessionsAndRebuildsFromTheNewChain(t *testing.T) {
	d := newDataFixture(t, 0)
	now := d.now()
	d.seedAudit(
		aEntry("a", "release", now.Add(-time.Hour)),
		aEntry("b", "hold", now.Add(-time.Hour)),
		aEntry("c", "block", now.Add(-time.Hour)),
	)
	rita := d.as("rita", nil)
	var before overviewResponse
	decode(t, rita.get("/api/overview"), &before)
	if before.Windows.All.Released != 1 || before.Windows.All.Held != 1 || before.Windows.All.Blocked != 1 {
		t.Fatalf("setup: overview = %+v", before.Windows.All)
	}
	// Warm the audit cache too.
	if rr := rita.get("/api/audit"); rr.Code != http.StatusOK {
		t.Fatalf("audit = %d", rr.Code)
	}

	// What `gateway demo reset` does to the log, with the server's own
	// descriptor still open.
	if _, _, _, err := audit.RestartChain(d.auditPath, func(n int, head string) audit.Entry {
		if n != 3 {
			t.Errorf("replaced chain length = %d, want 3", n)
		}
		return audit.Entry{Time: now.UTC(), PushID: "demo-reset-x", Actor: "system", Verdict: "demo-reset"}
	}); err != nil {
		t.Fatal(err)
	}
	d.srv.ResetState()

	if rr := rita.get("/api/overview"); rr.Code != http.StatusUnauthorized {
		t.Errorf("old session after ResetState: %d, want 401", rr.Code)
	}

	// A fresh login sees only the new chain.
	rita2 := d.as("rita2", nil)
	var after overviewResponse
	rr := rita2.get("/api/overview")
	decode(t, rr, &after)
	if !after.AuditIntact {
		t.Errorf("audit_intact false after a reset: %s", rr.Body)
	}
	if after.Windows.All != (counts{}) {
		t.Errorf("counts after reset = %+v, want none (demo-reset is not a push verdict)", after.Windows.All)
	}
	if after.Since == nil {
		t.Error("since is null; the new chain has one entry")
	}

	// The audit view was rebuilt too: exactly the demo-reset entry.
	var page struct {
		Total    int
		Entries  []map[string]any
		Verified struct{ OK bool }
	}
	ar := rita2.get("/api/audit")
	if ar.Code != http.StatusOK {
		t.Fatalf("audit = %d: %s", ar.Code, ar.Body)
	}
	decode(t, ar, &page)
	if len(page.Entries) != 1 || page.Entries[0]["verdict"] != "demo-reset" {
		t.Errorf("audit entries after reset = %v, want only demo-reset: %s", page.Entries, ar.Body)
	}

	// New pushes after the reset are counted from the new chain.
	d.seedAudit(aEntry("n1", "release", time.Now()))
	decode(t, rita2.get("/api/overview"), &after)
	if after.Windows.All.Released != 1 || !after.AuditIntact {
		t.Errorf("after a post-reset push: %+v intact=%v", after.Windows.All, after.AuditIntact)
	}
}
