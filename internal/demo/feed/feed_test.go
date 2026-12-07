package feed

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/demo"
	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gitutil"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/iac"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/signature"
)

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

func typeOf(t *testing.T, m Message) string {
	t.Helper()
	return decode(t, m)["type"].(string)
}

func TestVerdictMappingAndSkips(t *testing.T) {
	e := newEnv(t)
	verdicts := []string{"release", "block", "hold", "forwarded", "approved", "demo-reset", "rejected", "forward_failed", "expired", "mystery"}
	for i, v := range verdicts {
		p := pid(i + 1)
		e.report(p, []fnd{{"aws-access-key-id", finding.SeverityHigh}})
		e.add(v, p)
	}
	f := e.start()
	waitFor(t, 3*time.Second, "six events", func() bool {
		s, _ := f.Subscribe("")
		defer s.Unsubscribe()
		return len(s.Replay()) == 6
	})
	s, err := f.Subscribe("")
	if err != nil {
		t.Fatal(err)
	}
	var types, ids []string
	for _, m := range s.Replay() {
		types = append(types, typeOf(t, m))
		ids = append(ids, m.ID)
	}
	if want := []string{"released", "blocked", "held", "approved", "rejected", "expired"}; !slices.Equal(types, want) {
		t.Fatalf("types = %v, want %v", types, want)
	}
	// Skipped verdicts still consume sequence numbers (1-based, audit order).
	tag := epochA[:8]
	want := []string{tag + ".1", tag + ".2", tag + ".3", tag + ".5", tag + ".7", tag + ".9"}
	if !slices.Equal(ids, want) {
		t.Fatalf("ids = %v, want %v", ids, want)
	}
}

func TestPayloadAllowlistAndNoPrivateData(t *testing.T) {
	e := newEnv(t)
	for i := 1; i <= 4; i++ {
		p := pid(i)
		if i != 3 { // entry 3 has no findings and no report at all
			e.report(p, []fnd{{"aws-access-key-id", finding.SeverityHigh}})
		}
		e.add([]string{"release", "block", "hold", "approved"}[i-1], p)
	}
	f := e.start(func(o *Options) { o.ReportWait = 30 * time.Millisecond })
	s, err := f.Subscribe("")
	if err != nil {
		t.Fatal(err)
	}
	var got []Message
	got = append(got, s.Replay()...)
	for len(got) < 4 {
		got = append(got, recv(t, s, 3*time.Second))
	}
	for _, m := range got {
		v := decode(t, m)
		keys := make([]string, 0, 4)
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if !slices.Equal(keys, []string{"rules", "severity", "time", "type"}) {
			t.Fatalf("keys = %v", keys)
		}
		if _, ok := v["rules"].([]any); !ok {
			t.Fatalf("rules not an array: %s", m.Data)
		}
		if _, ok := v["severity"].(map[string]any); !ok {
			t.Fatalf("severity not an object: %s", m.Data)
		}
		if tm := v["time"].(string); tm != "2026-12-07T10:00:00Z" {
			t.Fatalf("time = %q", tm)
		}
		blob := string(m.Data) + m.ID + m.Event
		for _, bad := range []string{"zebra", "unicorn", "demo-visitor", "0123456789abcdef", "secret-repo-name", "refs/heads", "note", pid(1), pid(2), pid(3), pid(4), "push", "repo", "actor", "reason"} {
			if strings.Contains(blob, bad) {
				t.Fatalf("%q leaked into %q", bad, blob)
			}
		}
	}
	// The report-less entry is published empty, not null.
	if d := string(got[2].Data); !strings.Contains(d, `"rules":[]`) || !strings.Contains(d, `"severity":{}`) {
		t.Fatalf("empty payload = %s", d)
	}
}

func TestEnrichmentFiltersAndCounts(t *testing.T) {
	e := newEnv(t)
	p := pid(1)
	e.report(p,
		[]fnd{
			{"aws-access-key-id", finding.SeverityHigh},
			{"aws-access-key-id", finding.SeverityHigh}, // duplicate rule, counted twice
			{"github-token", finding.SeverityCritical},
			{"made-up-rule", finding.SeverityLow}, // unknown rule dropped
			{"commit-unsigned", finding.SeverityMedium},
			{"GHSA-abcd-2345-wxyz", finding.SeverityInfo}, // letters outside the GHSA alphabet: rule dropped, severity still counted
		},
		fnd{"gateway-token", finding.SeverityCritical}, // suppressed: skipped entirely
	)
	e.add("block", p)
	f := e.start()
	s, _ := f.Subscribe("")
	m := recv2(t, s)
	var ev Event
	if err := json.Unmarshal(m.Data, &ev); err != nil {
		t.Fatal(err)
	}
	if want := []string{"aws-access-key-id", "commit-unsigned", "github-token"}; !slices.Equal(ev.Rules, want) {
		t.Fatalf("rules = %v, want %v", ev.Rules, want)
	}
	if want := map[string]int{"high": 2, "critical": 1, "low": 1, "medium": 1, "info": 1}; !reflect.DeepEqual(ev.Severity, want) {
		t.Fatalf("severity = %v, want %v", ev.Severity, want)
	}
}

// recv2 returns the first message, from replay or live.
func recv2(t *testing.T, s *Sub) Message {
	t.Helper()
	if r := s.Replay(); len(r) > 0 {
		return r[0]
	}
	return recv(t, s, 3*time.Second)
}

func TestSeverityOutsideEnumNotCounted(t *testing.T) {
	e := newEnv(t)
	p := pid(1)
	raw := `{"runs":[{"results":[
	  {"ruleId":"aws-access-key-id","properties":{"severity":"high"}},
	  {"ruleId":"github-token","properties":{"severity":"<script>"}},
	  {"ruleId":"github-token","properties":{"severity":"unknown"}},
	  {"ruleId":"slack-token","properties":{"severity":"low"},"suppressions":[]}
	]}]}`
	if err := os.WriteFile(filepath.Join(e.reports, p+".sarif.json"), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	e.add("block", p)
	f := e.start()
	s, _ := f.Subscribe("")
	var ev Event
	_ = json.Unmarshal(recv2(t, s).Data, &ev)
	if !reflect.DeepEqual(ev.Severity, map[string]int{"high": 1, "low": 1}) {
		t.Fatalf("severity = %v", ev.Severity)
	}
	if !slices.Equal(ev.Rules, []string{"aws-access-key-id", "github-token", "slack-token"}) {
		t.Fatalf("rules = %v", ev.Rules)
	}
}

func TestKnownRuleID(t *testing.T) {
	ok := []string{
		"aws-access-key-id", "commit-unsigned", "commit-signature-invalid", "commit-signature-untrusted",
		"secrets.skipped", "iac.skipped", "deps.skipped",
		"GHSA-2cfg-hjmp-qrvw", "GHSA-xxxx-xxxx-xxxx", "CVE-2024-12345", "CVE-2021-1234567", "GO-2024-1234", "GO-2024-123456", "PYSEC-2023-1", "PYSEC-2023-123456",
	}
	bad := []string{
		"", "made-up", "AWS-ACCESS-KEY-ID", "x.skipped", "secrets.skipped\n",
		"GHSA-aaaa-aaaa-aaaa", "GHSA-xxxx-xxxx", "GHSA-xxxx-xxxx-xxxx-xxxx", "ghsa-xxxx-xxxx-xxxx", "GHSA-XXXX-XXXX-XXXX",
		"CVE-2024-123", "CVE-2024-12345678", "CVE-24-12345", "CVE-2024-12345 ", " CVE-2024-12345",
		"GO-2024-123", "GO-2024-1234567", "PYSEC-2023-", "PYSEC-2023-1234567", "PYSEC-2023-12a",
		"OSV-2024-1", "RUSTSEC-2024-0001", "MAL-2024-1", "CVE-2024-1234\nAKIA",
	}
	for _, id := range ok {
		if !KnownRuleID(id) {
			t.Errorf("KnownRuleID(%q) = false", id)
		}
	}
	for _, id := range bad {
		if KnownRuleID(id) {
			t.Errorf("KnownRuleID(%q) = true", id)
		}
	}
	for _, r := range secrets.DefaultRules {
		if !KnownRuleID(r.ID) {
			t.Errorf("secrets rule %q unknown", r.ID)
		}
	}
	for _, r := range iac.DefaultRules {
		if !KnownRuleID(r.ID) {
			t.Errorf("iac rule %q unknown", r.ID)
		}
	}
}

// The signature scanner's ids are literals with no exported list: run it and
// fail if it emits one KnownRuleID does not allow.
func TestKnownRuleIDCoversSignatureScanner(t *testing.T) {
	tg := &scanner.Target{Commits: []gitutil.Commit{
		{Hash: "a", Signature: gitutil.SigBad},
		{Hash: "b", Signature: gitutil.SigUnknownKey},
		{Hash: "c", Signature: gitutil.SigNoSignature},
	}}
	fs, err := signature.New(true).Scan(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 3 {
		t.Fatalf("scanner emitted %d findings, want 3", len(fs))
	}
	for _, x := range fs {
		if !KnownRuleID(x.RuleID) {
			t.Errorf("signature scanner emits %q, not allowed", x.RuleID)
		}
	}
	for _, x := range []finding.Finding{finding.NewSkip("iac", "f", "r", "m", 1, 0), finding.NewSkip("deps", "f", "r", "m", 1, 0)} {
		if !KnownRuleID(x.RuleID) {
			t.Errorf("skip notice %q not allowed", x.RuleID)
		}
	}
}

func TestReportTiming(t *testing.T) {
	t.Run("late report enriches", func(t *testing.T) {
		e := newEnv(t)
		f := e.start(func(o *Options) { o.ReportWait = 2 * time.Second })
		s, _ := f.Subscribe("")
		p := pid(1)
		e.add("block", p)
		quiet(t, s, 100*time.Millisecond) // waiting for the report
		e.report(p, []fnd{{"github-token", finding.SeverityCritical}})
		var ev Event
		_ = json.Unmarshal(recv(t, s, 2*time.Second).Data, &ev)
		if !slices.Equal(ev.Rules, []string{"github-token"}) || ev.Severity["critical"] != 1 {
			t.Fatalf("event = %+v", ev)
		}
	})
	t.Run("never written publishes empty after ReportWait", func(t *testing.T) {
		e := newEnv(t)
		f := e.start(func(o *Options) { o.ReportWait = 150 * time.Millisecond })
		s, _ := f.Subscribe("")
		start := time.Now()
		e.add("block", pid(1))
		m := recv(t, s, 3*time.Second)
		if d := time.Since(start); d < 120*time.Millisecond {
			t.Fatalf("published after %v, before ReportWait", d)
		}
		if !strings.Contains(string(m.Data), `"rules":[]`) {
			t.Fatalf("data = %s", m.Data)
		}
	})
	t.Run("order is preserved behind a waiting head", func(t *testing.T) {
		e := newEnv(t)
		f := e.start(func(o *Options) { o.ReportWait = 400 * time.Millisecond })
		s, _ := f.Subscribe("")
		e.add("block", pid(1)) // report missing
		e.add("hold", pid(2))
		e.report(pid(2), []fnd{{"aws-access-key-id", finding.SeverityHigh}})
		quiet(t, s, 150*time.Millisecond) // entry 2 is ready but must not overtake entry 1
		m1 := recv(t, s, 3*time.Second)
		m2 := recv(t, s, 3*time.Second)
		if typeOf(t, m1) != "blocked" || typeOf(t, m2) != "held" {
			t.Fatalf("order = %s then %s", m1.Data, m2.Data)
		}
		if !strings.HasSuffix(m1.ID, ".1") || !strings.HasSuffix(m2.ID, ".2") {
			t.Fatalf("ids = %s, %s", m1.ID, m2.ID)
		}
		if !strings.Contains(string(m2.Data), "aws-access-key-id") {
			t.Fatalf("entry 2 lost its enrichment: %s", m2.Data)
		}
	})
	t.Run("approved reuses the original push report", func(t *testing.T) {
		e := newEnv(t)
		p := pid(1)
		e.report(p, []fnd{{"slack-token", finding.SeverityHigh}})
		e.add("hold", p)
		e.add("approved", p)
		f := e.start()
		s, _ := f.Subscribe("")
		waitFor(t, 3*time.Second, "both events", func() bool { return len(s.Replay()) == 2 || len(s.C()) > 0 })
		var all []Message
		all = append(all, s.Replay()...)
		for len(all) < 2 {
			all = append(all, recv(t, s, 2*time.Second))
		}
		for _, m := range all {
			if !strings.Contains(string(m.Data), "slack-token") {
				t.Fatalf("not enriched: %s", m.Data)
			}
		}
	})
}

func TestInvalidPushIDsNeverTouchTheFileSystem(t *testing.T) {
	e := newEnv(t)
	// Decoys one level above ReportsDir, and a report-shaped file for a
	// traversal that would resolve to it.
	decoy := `{"runs":[{"results":[{"ruleId":"aws-access-key-id","properties":{"severity":"high"}}]}]}`
	for _, name := range []string{"x.sarif.json", "a.sarif.json"} {
		if err := os.WriteFile(filepath.Join(filepath.Dir(e.reports), name), []byte(decoy), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(e.reports, "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.reports, "a", "b.sarif.json"), []byte(decoy), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := []string{"../x", "a/b", ".", "..", "", strings.Repeat("a", 4096), "0123456789ABCDEF", "0123456789abcdef0", "0123456789abcde", "0123456789abcde.", "demo-reset-abcdef01"}
	for _, id := range bad {
		if _, _, st := readReport(e.reports, id, KnownRuleID); st != reportNone {
			t.Errorf("id %q: state %v, want none", id, st)
		}
		e.add("block", id)
	}
	f := e.start(func(o *Options) { o.ReportWait = time.Hour })
	s, _ := f.Subscribe("")
	var got []Message
	got = append(got, s.Replay()...)
	for len(got) < len(bad) {
		got = append(got, recv(t, s, 3*time.Second))
	}
	for _, m := range got {
		if !strings.Contains(string(m.Data), `"rules":[]`) || !strings.Contains(string(m.Data), `"severity":{}`) {
			t.Fatalf("invalid push id was enriched: %s", m.Data)
		}
	}
}

func TestOversizedReportIsEmpty(t *testing.T) {
	e := newEnv(t)
	p := pid(1)
	pad := strings.Repeat(" ", maxReport)
	body := `{"runs":[{"results":[{"ruleId":"aws-access-key-id","properties":{"severity":"high"}}]}]}` + pad
	if err := os.WriteFile(filepath.Join(e.reports, p+".sarif.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	e.add("block", p)
	f := e.start(func(o *Options) { o.ReportWait = time.Hour })
	s, _ := f.Subscribe("")
	m := recv2(t, s)
	if !strings.Contains(string(m.Data), `"rules":[]`) {
		t.Fatalf("oversized report enriched: %s", m.Data)
	}
}

func TestGuardDropsEvent(t *testing.T) {
	e := newEnv(t)
	for i := 1; i <= 3; i++ {
		e.report(pid(i), []fnd{{"aws-access-key-id", finding.SeverityHigh}})
		e.add("block", pid(i))
	}
	calls := 0
	f := e.start(func(o *Options) {
		o.Guard = func(b []byte) []string {
			calls++
			if calls == 2 {
				return []string{"fake-rule"}
			}
			return nil
		}
	})
	waitFor(t, 3*time.Second, "events", func() bool {
		x, _ := f.Subscribe("")
		defer x.Unsubscribe()
		return len(x.Replay()) == 2
	})
	s, _ := f.Subscribe("")
	var ids []string
	for _, m := range s.Replay() {
		ids = append(ids, m.ID)
	}
	tag := epochA[:8]
	if !slices.Equal(ids, []string{tag + ".1", tag + ".3"}) {
		t.Fatalf("ids = %v", ids)
	}
	logged := strings.Join(e.logs.all(), "\n")
	if !strings.Contains(logged, "fake-rule") || !strings.Contains(logged, "seq=2") {
		t.Fatalf("drop not logged with rule ids and seq: %s", logged)
	}
	if strings.Contains(logged, "aws-access-key-id") {
		t.Fatalf("log contains payload content: %s", logged)
	}
}

func TestDefaultGuardDropsCredentialPayload(t *testing.T) {
	// The real guard on a real credential-shaped string: proves the default
	// wiring is the secrets scanner, and that a normal payload passes.
	f, err := New(Options{AuditLog: "x", ReportsDir: "y"})
	if err != nil {
		t.Fatal(err)
	}
	clean, _ := json.Marshal(Event{Type: "blocked", Rules: []string{"aws-access-key-id"}, Severity: map[string]int{"high": 1}, Time: time.Now().UTC()})
	if hit := f.o.Guard(clean); len(hit) != 0 {
		t.Fatalf("clean payload flagged: %v", hit)
	}
	if hit := f.o.Guard([]byte(`{"type":"AKIAIOSFODNN7EXAMPLQ"}`)); len(hit) == 0 {
		t.Fatalf("credential-shaped payload not flagged")
	}
}

func fill(t *testing.T, e *env, n int) {
	t.Helper()
	for i := 1; i <= n; i++ {
		e.report(pid(i), []fnd{{"aws-access-key-id", finding.SeverityHigh}})
		e.add("block", pid(i))
	}
}

func seqs(t *testing.T, ms []Message) []int {
	t.Helper()
	var out []int
	for _, m := range ms {
		if m.Event != "" {
			continue
		}
		_, n, _ := strings.Cut(m.ID, ".")
		v, err := strconv.Atoi(n)
		if err != nil {
			t.Fatalf("id %q", m.ID)
		}
		out = append(out, v)
	}
	return out
}

func rng(a, b int) []int {
	var out []int
	for i := a; i <= b; i++ {
		out = append(out, i)
	}
	return out
}

func TestRingAndReplay(t *testing.T) {
	e := newEnv(t)
	fill(t, e, 30)
	f := e.start(func(o *Options) { o.Ring = 25; o.Replay = 5 })
	waitFor(t, 3*time.Second, "ring filled", func() bool {
		s, _ := f.Subscribe("")
		defer s.Unsubscribe()
		return len(s.Replay()) == 5 && s.Replay()[4].ID == epochA[:8]+".30"
	})
	tag := epochA[:8]
	cases := []struct {
		name  string
		id    string
		reset bool
		want  []int
	}{
		{"none", "", false, rng(26, 30)},
		{"same tag newer only", tag + ".27", false, rng(28, 30)},
		{"same tag caught up", tag + ".30", false, nil},
		{"oldest allowed edge", tag + ".5", false, rng(6, 30)},
		{"too old", tag + ".4", true, rng(26, 30)},
		{"other tag", "deadbeef.28", true, rng(26, 30)},
		{"future n", tag + ".31", true, rng(26, 30)},
		{"garbage", "garbage", true, rng(26, 30)},
		{"negative", tag + ".-1", true, rng(26, 30)},
		{"empty n", tag + ".", true, rng(26, 30)},
		{"huge n", tag + ".99999999999999999999", true, rng(26, 30)},
		{"signed", tag + ".+5", true, rng(26, 30)},
		{"extra dots", tag + ".5.6", true, rng(26, 30)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, err := f.Subscribe(c.id)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Unsubscribe()
			r := s.Replay()
			hasReset := len(r) > 0 && r[0].Event == "reset"
			if hasReset != c.reset {
				t.Fatalf("reset = %v, want %v (%v)", hasReset, c.reset, r)
			}
			if hasReset && (r[0].ID != tag+".0" || r[0].Data != nil) {
				t.Fatalf("reset message = %+v", r[0])
			}
			if got := seqs(t, r); !slices.Equal(got, c.want) {
				t.Fatalf("replay seqs = %v, want %v", got, c.want)
			}
		})
	}
}

func TestSubscribeLosesNothingBetweenReplayAndLive(t *testing.T) {
	e := newEnv(t)
	f := e.start(func(o *Options) {
		o.Poll = time.Millisecond
		o.ReportWait = time.Millisecond
		o.SubBuffer = 256
		o.Replay = 10
	})
	const total = 150
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for i := 1; i <= total; i++ {
			e.add("release", pid(i))
			if i%7 == 0 {
				time.Sleep(time.Millisecond)
			}
		}
	}()
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for w := 0; w < 12; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(w) * 4 * time.Millisecond)
			s, err := f.Subscribe("")
			if err != nil {
				errs <- err.Error()
				return
			}
			defer s.Unsubscribe()
			var got []Message
			got = append(got, s.Replay()...)
			deadline := time.After(10 * time.Second)
			for {
				if n := seqs2(got); len(n) > 0 && n[len(n)-1] == total {
					break
				}
				select {
				case m, ok := <-s.C():
					if !ok {
						errs <- fmt.Sprintf("sub %d closed, dropped=%v", w, s.Dropped())
						return
					}
					got = append(got, m)
				case <-deadline:
					errs <- fmt.Sprintf("sub %d timed out", w)
					return
				}
			}
			n := seqs2(got)
			for i := 1; i < len(n); i++ {
				if n[i] != n[i-1]+1 {
					errs <- fmt.Sprintf("sub %d: gap or duplicate %d -> %d", w, n[i-1], n[i])
					return
				}
			}
		}()
	}
	wg.Wait()
	<-writerDone
	close(errs)
	for m := range errs {
		t.Error(m)
	}
}

func seqs2(ms []Message) []int {
	var out []int
	for _, m := range ms {
		_, n, _ := strings.Cut(m.ID, ".")
		v, _ := strconv.Atoi(n)
		out = append(out, v)
	}
	return out
}

func TestSlowSubscriberDroppedFastOneUnaffected(t *testing.T) {
	e := newEnv(t)
	f := e.start(func(o *Options) { o.SubBuffer = 4; o.ReportWait = time.Millisecond; o.Poll = 2 * time.Millisecond })
	slow, _ := f.Subscribe("")
	fast, _ := f.Subscribe("")
	defer fast.Unsubscribe()
	var worst time.Duration
	for i := 1; i <= 12; i++ {
		start := time.Now()
		e.add("release", pid(i))
		m := recv(t, fast, 2*time.Second)
		if want := fmt.Sprintf("%s.%d", epochA[:8], i); m.ID != want {
			t.Fatalf("fast got %s, want %s", m.ID, want)
		}
		if d := time.Since(start); d > worst {
			worst = d
		}
		if d := time.Since(start); d > 200*time.Millisecond {
			t.Fatalf("event %d reached the fast reader after %v", i, d)
		}
	}
	t.Logf("worst fast latency %v", worst)
	if !slow.Dropped() {
		t.Fatal("slow subscriber was not dropped")
	}
	n := 0
	for range slow.C() { // closed: drains its buffer then ends
		n++
	}
	if n != 4 {
		t.Fatalf("slow buffered %d messages, want 4", n)
	}
	if f.Subscribers() != 1 {
		t.Fatalf("subscribers = %d, want 1", f.Subscribers())
	}
	if fast.Dropped() {
		t.Fatal("fast subscriber dropped")
	}
	slow.Unsubscribe() // idempotent after a drop
}

func TestPublishNeverBlocksOnStuckSubscribers(t *testing.T) {
	e := newEnv(t)
	f := e.start(func(o *Options) { o.SubBuffer = 1; o.ReportWait = time.Millisecond; o.Poll = 2 * time.Millisecond })
	var stuck []*Sub
	for i := 0; i < 50; i++ {
		s, _ := f.Subscribe("")
		stuck = append(stuck, s)
	}
	start := time.Now()
	for i := 1; i <= 20; i++ {
		e.add("release", pid(i))
	}
	waitFor(t, 3*time.Second, "all stuck dropped", func() bool { return f.Subscribers() == 0 })
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v", d)
	}
	for _, s := range stuck {
		if !s.Dropped() {
			t.Fatal("not dropped")
		}
	}
}

func TestDemoResetThenResetCallback(t *testing.T) {
	e := newEnv(t)
	fill(t, e, 5)
	f := e.start()
	waitFor(t, 3*time.Second, "old events", func() bool {
		x, _ := f.Subscribe("")
		defer x.Unsubscribe()
		return len(x.Replay()) == 5
	})
	s, _ := f.Subscribe("")
	defer s.Unsubscribe()
	oldTag := epochA[:8]

	// A reset the way internal/demo does it: restart the chain in place, then
	// store the new epoch.
	if _, _, _, err := audit.RestartChain(e.audit, func(n int, head string) audit.Entry {
		return audit.Entry{Time: time.Now().UTC(), PushID: "demo-reset-" + epochB[:8], Actor: "system", Verdict: "demo-reset"}
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond) // many polls hit the broken follower
	if n := e.logs.count(slog.LevelWarn); n != 0 {
		t.Fatalf("%d warn/error records while waiting for the reset: %v", n, e.logs.all())
	}
	if n := countMsg(e.logs, "audit log restarted"); n != 1 {
		t.Fatalf("restart logged %d times, want once: %v", n, e.logs.all())
	}
	e.setEpoch(epochB)

	f.Reset() // what Watcher.OnReset does (see TestResetViaWatcherCallback)

	m := recv(t, s, 2*time.Second)
	if m.Event != "reset" || m.ID != epochB[:8]+".0" || m.Data != nil {
		t.Fatalf("got %+v, want reset", m)
	}
	if x, _ := f.Subscribe(""); len(x.Replay()) != 0 {
		t.Fatalf("ring not cleared: %v", x.Replay())
	}

	// New chain: entry 1 was the demo-reset (skipped); the next gets seq 2.
	e2, err := audit.Open(e.audit, audit.WithLogger(slog.New(slog.DiscardHandler)))
	if err != nil {
		t.Fatal(err)
	}
	defer e2.Close()
	e.report(pid(40), []fnd{{"github-token", finding.SeverityHigh}})
	if _, err := e2.Append(audit.Entry{Time: time.Now().UTC(), PushID: pid(40), Verdict: "block"}); err != nil {
		t.Fatal(err)
	}
	m = recv(t, s, 2*time.Second)
	if m.ID != epochB[:8]+".2" || m.ID[:8] == oldTag || !strings.Contains(string(m.Data), "github-token") {
		t.Fatalf("after reset got %s %s", m.ID, m.Data)
	}
	if n := e.logs.count(slog.LevelWarn); n != 0 {
		t.Fatalf("warn/error after reset: %v", e.logs.all())
	}
}

func countMsg(h *captureHandler, sub string) int {
	n := 0
	for _, l := range h.all() {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

func TestResetViaWatcherCallback(t *testing.T) {
	e := newEnv(t)
	fill(t, e, 3)
	f := e.start()
	w := demo.NewWatcher(e.epoch, nil)
	w.OnReset(func(string) { f.Reset() })
	w.Check()
	waitFor(t, 3*time.Second, "events", func() bool {
		x, _ := f.Subscribe("")
		defer x.Unsubscribe()
		return len(x.Replay()) == 3
	})
	s, _ := f.Subscribe("")
	defer s.Unsubscribe()
	e.setEpoch(epochB)
	if !w.Check() {
		t.Fatal("watcher did not see the new epoch")
	}
	if m := recv(t, s, 2*time.Second); m.Event != "reset" || m.ID != epochB[:8]+".0" {
		t.Fatalf("got %+v", m)
	}
}

func TestTamperingStopsTheFeedUntilReset(t *testing.T) {
	e := newEnv(t)
	fill(t, e, 3)
	f := e.start(func(o *Options) { o.ReportWait = time.Millisecond; o.Grace = 100 * time.Millisecond })
	waitFor(t, 3*time.Second, "3 events", func() bool {
		x, _ := f.Subscribe("")
		defer x.Unsubscribe()
		return len(x.Replay()) == 3
	})
	s, _ := f.Subscribe("")
	defer s.Unsubscribe()
	// Flip a byte in the middle of the first line, same length: the file does
	// not shrink, so only the hash chain can notice.
	b, err := os.ReadFile(e.audit)
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(b), `"verdict":"block"`)
	off := i + len(`"verdict":"`)
	b[off] = 'B'
	// Write only the flipped byte, in place. os.WriteFile truncates first, and
	// a poll in that gap would see the log shrink and read it as a reset.
	tf, err := os.OpenFile(e.audit, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tf.WriteAt(b[off:off+1], int64(off)); err != nil {
		tf.Close()
		t.Fatal(err)
	}
	if err := tf.Close(); err != nil {
		t.Fatal(err)
	}
	// An honest append would now chain from a tampered tail; add a line the
	// follower would otherwise publish.
	f2, _ := os.OpenFile(e.audit, os.O_APPEND|os.O_WRONLY, 0o600)
	f2.WriteString(`{"verdict":"block"}` + "\n")
	f2.Close()

	waitFor(t, 3*time.Second, "error log", func() bool { return countMsg(e.logs, "failed verification") == 1 })
	time.Sleep(80 * time.Millisecond)
	if n := e.logs.count(slog.LevelError); n != 1 {
		t.Fatalf("%d error records, want exactly 1: %v", n, e.logs.all())
	}
	if n := countMsg(e.logs, "restarted"); n != 0 {
		t.Fatalf("tampering classified as a reset: %v", e.logs.all())
	}
	quiet(t, s, 50*time.Millisecond)

	// A reset recovers: fresh chain, new events flow.
	if err := os.Remove(e.audit); err != nil {
		t.Fatal(err)
	}
	l, err := audit.Open(e.audit, audit.WithLogger(slog.New(slog.DiscardHandler)))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	e.setEpoch(epochB)
	f.Reset()
	if m := recv(t, s, time.Second); m.Event != "reset" {
		t.Fatalf("got %+v", m)
	}
	e.report(pid(9), []fnd{{"github-token", finding.SeverityHigh}})
	l.Append(audit.Entry{Time: time.Now().UTC(), PushID: pid(9), Verdict: "block"})
	if m := recv(t, s, 2*time.Second); m.ID != epochB[:8]+".1" {
		t.Fatalf("got %s", m.ID)
	}
}

func TestMissingLogIsQuiet(t *testing.T) {
	d := t.TempDir()
	logs := &captureHandler{}
	f, err := New(Options{AuditLog: filepath.Join(d, "nope.jsonl"), ReportsDir: d, EpochDir: d, Poll: 2 * time.Millisecond, Log: slog.New(logs)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()
	time.Sleep(60 * time.Millisecond)
	cancel()
	<-done
	// Only the missing-epoch warning (once) may appear; nothing about the log.
	if n := logs.count(slog.LevelWarn); n != 1 {
		t.Fatalf("warn records = %d: %v", n, logs.all())
	}
	if s := strings.Join(logs.all(), "|"); !strings.Contains(s, "epoch") {
		t.Fatalf("unexpected warning: %s", s)
	}
}

func TestMissingEpochUsesFixedTag(t *testing.T) {
	e := newEnv(t)
	os.Remove(filepath.Join(e.epoch, "epoch"))
	e.report(pid(1), nil)
	e.add("release", pid(1))
	f := e.start()
	s, _ := f.Subscribe("")
	if m := recv2(t, s); m.ID != "00000000.1" {
		t.Fatalf("id = %s", m.ID)
	}
	f.Reset()
	f.Reset()
	if n := countMsg(e.logs, "epoch unavailable"); n != 1 {
		t.Fatalf("warned %d times, want once", n)
	}
}

func TestClose(t *testing.T) {
	e := newEnv(t)
	o := e.opts()
	f, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { f.Run(context.Background()); close(done) }()
	var subs []*Sub
	for i := 0; i < 5; i++ {
		s, _ := f.Subscribe("")
		subs = append(subs, s)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ { // concurrent and repeated
		wg.Add(1)
		go func() { defer wg.Done(); f.Close() }()
	}
	wg.Wait()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after Close")
	}
	for _, s := range subs {
		select {
		case _, ok := <-s.C():
			if ok {
				t.Fatal("message after close")
			}
		case <-time.After(time.Second):
			t.Fatal("channel not closed")
		}
		if s.Dropped() {
			t.Fatal("Close is not a drop")
		}
		s.Unsubscribe()
	}
	if _, err := f.Subscribe(""); err != ErrClosed {
		t.Fatalf("Subscribe after Close = %v", err)
	}
	f.Reset() // no panic
	if f.Subscribers() != 0 {
		t.Fatal("subscribers remain")
	}
}

func TestNoGoroutineLeaks(t *testing.T) {
	runtime.GC()
	settle := func() int {
		time.Sleep(20 * time.Millisecond)
		return runtime.NumGoroutine()
	}
	base := settle()

	e := newEnv(t)
	fill(t, e, 10)
	o := e.opts()
	o.SubBuffer = 2
	f, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()

	var subs []*Sub
	for i := 0; i < 20; i++ {
		s, _ := f.Subscribe("")
		subs = append(subs, s)
	}
	for _, s := range subs[:5] {
		s.Unsubscribe()
	}
	e.add("release", pid(11)) // overflows the unread SubBuffer: drops the rest
	e.add("release", pid(12))
	e.add("release", pid(13))
	waitFor(t, 3*time.Second, "drops", func() bool { return f.Subscribers() == 0 })
	s, _ := f.Subscribe("")
	_ = s
	cancel()
	f.Close()
	<-done

	deadline := time.Now().Add(3 * time.Second)
	for {
		if n := runtime.NumGoroutine(); n <= base {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<16)
			buf = buf[:runtime.Stack(buf, true)]
			t.Fatalf("goroutines = %d, baseline %d\n%s", runtime.NumGoroutine(), base, buf)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNewValidatesOptions(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("empty options accepted")
	}
}

// An idle demo: the old chain held only a demo-reset entry, so the restarted
// chain is the same size and the follower reports "rewritten in place" before
// the new epoch is stored (RestartChain first, epoch second, as reset.go does).
func TestIdleDemoResetIsNotTampering(t *testing.T) {
	e := newEnv(t)
	e.log.Close()
	restart := func(epoch string) {
		t.Helper()
		if _, _, _, err := audit.RestartChain(e.audit, func(int, string) audit.Entry {
			return audit.Entry{Time: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC), PushID: "demo-reset-" + epoch[:8],
				Actor: "system", Verdict: "demo-reset", Reasons: []string{"same length"}}
		}); err != nil {
			t.Fatal(err)
		}
	}
	restart(epochA)
	f := e.start(func(o *Options) { o.Grace = 3 * time.Second })
	waitFor(t, 2*time.Second, "first entry consumed", func() bool {
		f.pollMu.Lock()
		defer f.pollMu.Unlock()
		return f.fol.Count() == 1
	})
	s, _ := f.Subscribe("")
	defer s.Unsubscribe()

	restart(epochB) // same size as before: not a shrink
	waitFor(t, 2*time.Second, "break noticed", func() bool {
		f.pollMu.Lock()
		defer f.pollMu.Unlock()
		return f.brokenAt == condPending
	})
	time.Sleep(50 * time.Millisecond) // epoch not stored yet: still no verdict
	if n := e.logs.count(slog.LevelWarn); n != 0 {
		t.Fatalf("warn/error before the epoch was stored: %v", e.logs.all())
	}
	e.setEpoch(epochB)
	waitFor(t, 2*time.Second, "restart logged", func() bool { return countMsg(e.logs, "audit log restarted") == 1 })
	time.Sleep(50 * time.Millisecond)
	if n := e.logs.count(slog.LevelWarn); n != 0 {
		t.Fatalf("warn/error records: %v", e.logs.all())
	}
	if n := countMsg(e.logs, "audit log restarted"); n != 1 {
		t.Fatalf("restart logged %d times: %v", n, e.logs.all())
	}

	f.Reset()
	if m := recv(t, s, time.Second); m.Event != "reset" {
		t.Fatalf("got %+v", m)
	}
	l, err := audit.Open(e.audit, audit.WithLogger(slog.New(slog.DiscardHandler)))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	e.report(pid(7), []fnd{{"github-token", finding.SeverityHigh}})
	l.Append(audit.Entry{Time: time.Now().UTC(), PushID: pid(7), Verdict: "block"})
	if m := recv(t, s, 2*time.Second); m.ID != epochB[:8]+".2" {
		t.Fatalf("got %s", m.ID)
	}
	if n := e.logs.count(slog.LevelWarn); n != 0 {
		t.Fatalf("warn/error records: %v", e.logs.all())
	}
}
