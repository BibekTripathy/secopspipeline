package redteam

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// Thresholds the corpus enforces. They are floors, not targets: raise them
// as detection improves, and never lower one to make a change pass.
//
// The floor sits just under the current rate so the corpus works as a
// regression net. What it cannot do is measure detection of credential
// shapes nobody has thought of: every case here was written against a rule
// that already exists, so a high rate means "no regression", not
// "nothing escapes". Adding cases for shapes the scanner misses is the
// ongoing work, and the rate is expected to fall when that happens.
const (
	minDetectionRate   = 0.95
	maxFalsePositives  = 0
	minCorpusPositives = 50
)

// scanCase runs the secrets scanner over one case's content.
//
// It calls the scanner's content path directly rather than going through a
// git repository: the corpus measures detection, and the e2e suite already
// covers the plumbing that gets content to the scanner.
//
// A name on the skip list no longer exempts a case: the scanner reads text
// under any name, so the corpus must too.
func scanCase(t *testing.T, s *secrets.Scanner, c Case) []finding.Finding {
	t.Helper()
	return s.ScanContent(context.Background(), c.Path, []byte(c.Content))
}

// detections drops secrets.skipped notices. They report content that was
// not scanned; they are not credential findings, so they are neither
// detections nor false positives. The evasion tests assert on them directly.
func detections(fs []finding.Finding) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		if f.RuleID != finding.RuleSecretsSkipped {
			out = append(out, f)
		}
	}
	return out
}

// TestCorpusIsLargeEnough guards the corpus itself. The project claims a
// detection rate over 50 planted secrets; a rate measured over 10 would be
// a different, weaker claim.
func TestCorpusIsLargeEnough(t *testing.T) {
	if n := len(Positives()); n < minCorpusPositives {
		t.Errorf("corpus has %d planted secrets, want at least %d", n, minCorpusPositives)
	}
}

// TestCorpusCasesAreWellFormed catches a case whose planted value drifted
// out of its content, which would otherwise read as a detection failure.
func TestCorpusCasesAreWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range Build() {
		if c.Name == "" {
			t.Error("a case has no name")
		}
		if seen[c.Name] {
			t.Errorf("duplicate case name %q", c.Name)
		}
		seen[c.Name] = true

		if c.IsPositive() && c.WantLine == 0 {
			t.Errorf("%s: planted value is not present in the content", c.Name)
		}
	}
}

// TestDetectionRate is the headline measurement: what fraction of planted
// secrets the scanner finds.
func TestDetectionRate(t *testing.T) {
	s := secrets.New(nil)

	var (
		detected int
		missed   []Case
		byRule   = map[string][2]int{} // rule -> [detected, total]
	)

	positives := Positives()
	for _, c := range positives {
		found := scanCase(t, s, c)
		hit := hasRule(found, c.WantRule)

		stat := byRule[c.WantRule]
		stat[1]++
		if hit {
			stat[0]++
			detected++
		} else {
			missed = append(missed, c)
		}
		byRule[c.WantRule] = stat
	}

	rate := float64(detected) / float64(len(positives))
	t.Logf("detection rate: %d/%d = %.1f%%", detected, len(positives), rate*100)
	t.Log(ruleTable(byRule))

	for _, c := range missed {
		t.Logf("  MISSED %-36s %-24s %s", c.Name, c.WantRule, c.Note)
	}

	if rate < minDetectionRate {
		t.Errorf("detection rate %.1f%% is below the %.0f%% floor", rate*100, minDetectionRate*100)
	}
}

// TestFalsePositiveRate is the other half of the measurement, and the one
// that keeps the scanner usable. A scanner nobody trusts gets bypassed.
func TestFalsePositiveRate(t *testing.T) {
	s := secrets.New(nil)

	var falsePositives int
	negatives := Negatives()
	for _, c := range negatives {
		found := detections(scanCase(t, s, c))
		if len(found) == 0 {
			continue
		}
		falsePositives++
		for _, f := range found {
			t.Logf("  FALSE POSITIVE %-34s %-24s line %d  (%s)", c.Name, f.RuleID, f.Line, c.Note)
		}
	}

	t.Logf("false positives: %d/%d look-alike files", falsePositives, len(negatives))
	if falsePositives > maxFalsePositives {
		t.Errorf("%d false positive(s), want at most %d", falsePositives, maxFalsePositives)
	}
}

// TestReportedLinesAreCorrect: a finding that points at the wrong line
// sends the developer hunting, so the location is part of the contract.
func TestReportedLinesAreCorrect(t *testing.T) {
	s := secrets.New(nil)

	for _, c := range Positives() {
		if c.WantLine == 0 {
			continue
		}
		found := scanCase(t, s, c)
		var got []int
		for _, f := range found {
			if f.RuleID == c.WantRule {
				got = append(got, f.Line)
			}
		}
		if len(got) == 0 {
			continue // a miss, already reported by TestDetectionRate
		}
		if !contains(got, c.WantLine) {
			t.Errorf("%s: reported line(s) %v, want %d", c.Name, got, c.WantLine)
		}
	}
}

// TestNoFindingLeaksItsSecret sweeps the whole corpus: no reported value
// may contain the credential it found.
func TestNoFindingLeaksItsSecret(t *testing.T) {
	s := secrets.New(nil)

	for _, c := range Positives() {
		for _, f := range scanCase(t, s, c) {
			if f.Redacted == "" {
				t.Errorf("%s: finding %s has no redacted excerpt", c.Name, f.RuleID)
				continue
			}
			if strings.Contains(c.Content, f.Redacted) {
				t.Errorf("%s: finding %s reports %q verbatim from the file",
					c.Name, f.RuleID, f.Redacted)
			}
		}
	}
}

// TestReportFile writes the measurement to disk when asked, so the number
// in the README comes from a run rather than from memory.
//
//	make redteam
func TestReportFile(t *testing.T) {
	// go test runs with the package directory as the working directory,
	// so the path must be absolute to land where the caller meant.
	path := os.Getenv("REDTEAM_REPORT")
	if path == "" {
		t.Skip("set REDTEAM_REPORT=<absolute path> to write the detection report")
	}
	if !filepath.IsAbs(path) {
		t.Fatalf("REDTEAM_REPORT must be an absolute path, got %q", path)
	}

	s := secrets.New(nil)
	var detected, falsePositives int
	byRule := map[string][2]int{}

	positives := Positives()
	for _, c := range positives {
		stat := byRule[c.WantRule]
		stat[1]++
		if hasRule(scanCase(t, s, c), c.WantRule) {
			stat[0]++
			detected++
		}
		byRule[c.WantRule] = stat
	}
	negatives := Negatives()
	for _, c := range negatives {
		if len(detections(scanCase(t, s, c))) > 0 {
			falsePositives++
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# Secrets scanner detection report\n\n")
	fmt.Fprintf(&b, "Corpus seed `%d`. Regenerate with `make redteam`.\n\n", Seed)
	fmt.Fprintf(&b, "| Metric | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Planted secrets | %d |\n", len(positives))
	fmt.Fprintf(&b, "| Detected | %d |\n", detected)
	fmt.Fprintf(&b, "| **Detection rate** | **%.1f%%** |\n", float64(detected)/float64(len(positives))*100)
	fmt.Fprintf(&b, "| Look-alike files | %d |\n", len(negatives))
	fmt.Fprintf(&b, "| False positives | %d |\n\n", falsePositives)
	fmt.Fprintf(&b, "## By rule\n\n%s\n", ruleTable(byRule))
	b.WriteString(`## What this number means

Every case in the corpus was written against a rule that already exists, so
a high rate means the scanner has not regressed -- not that nothing escapes
it. The corpus earns its keep in two other ways: it caught two real gaps in
the generic-assignment rule (a quoted JSON key, and a keyword with a suffix
such as ` + "`SECRET_KEY`" + `), and it fails the build if a rule change
breaks detection or starts firing on look-alikes.

The false positive count is the number to watch. A scanner that cries wolf
gets bypassed, which is worse than no scanner at all.
`)

	writeFrontierSection(&b, s, len(positives), detected)
	writePushSection(t, &b, s)
	writeEvasionSection(&b)

	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatalf("write report: %v", err)
	}
	t.Logf("wrote %s", path)
}

func ruleTable(byRule map[string][2]int) string {
	rules := make([]string, 0, len(byRule))
	for r := range byRule {
		rules = append(rules, r)
	}
	sort.Strings(rules)

	var b strings.Builder
	b.WriteString("| Rule | Detected | Planted |\n|---|---|---|\n")
	for _, r := range rules {
		stat := byRule[r]
		b.WriteString(fmt.Sprintf("| %s | %d | %d |\n", r, stat[0], stat[1]))
	}
	return b.String()
}

func hasRule(fs []finding.Finding, id string) bool {
	for _, f := range fs {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func contains(ns []int, want int) bool {
	for _, n := range ns {
		if n == want {
			return true
		}
	}
	return false
}

// detectedOnLine returns the sorted, unique ids of the rules that fired on
// the given line, ignoring secrets.skipped notices.
func detectedOnLine(fs []finding.Finding, line int) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range detections(fs) {
		if f.Line == line && !seen[f.RuleID] {
			seen[f.RuleID] = true
			out = append(out, f.RuleID)
		}
	}
	sort.Strings(out)
	return out
}

// numberWord spells 1-9 as a word and anything else as digits.
func numberWord(n int) string {
	words := []string{"Zero", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine"}
	if n >= 0 && n < len(words) {
		return words[n]
	}
	return fmt.Sprintf("%d", n)
}

func ruleExists(id string) bool {
	for _, r := range secrets.DefaultRules {
		if r.ID == id {
			return true
		}
	}
	return false
}

func firedOrNone(rules []string) string {
	if len(rules) == 0 {
		return "none"
	}
	return "`" + strings.Join(rules, "`, `") + "`"
}

func writeFrontierSection(b *strings.Builder, s *secrets.Scanner, mainTotal, mainDetected int) {
	frontier := Frontier()
	var frontDetected int
	rows := make([]string, 0, len(frontier))
	for _, c := range frontier {
		fired := detectedOnLine(s.ScanContent(context.Background(), c.Path, []byte(c.Content)), c.WantLine)
		result := "missed"
		if len(fired) > 0 {
			frontDetected++
			result = "detected"
		}
		want := "`" + c.WantRule + "`"
		if !ruleExists(c.WantRule) {
			want += " (no such rule yet)"
		}
		rows = append(rows, fmt.Sprintf("| `%s` | `%s` | %s | %s | %s |\n",
			c.Name, c.Path, want, result, firedOrNone(fired)))
	}
	total := mainTotal + len(frontier)
	all := mainDetected + frontDetected

	b.WriteString("\n## Frontier: shapes the scanner misses\n\n")
	b.WriteString("The main corpus only holds shapes a rule already covers, so its rate cannot go\n" +
		"down by finding new gaps. The frontier is the opposite: credential shapes that\n" +
		"real projects use and the scanner does not catch. It is reported here, not\n" +
		"enforced: it does not count toward the detection floor and a miss does not\n" +
		"fail the build. A frontier case that is detected fails `TestFrontierStaysMissed`\n" +
		"and moves into the main corpus, so the two sets stay honest.\n\n")
	b.WriteString("| Set | Detected | Total | Rate |\n|---|---|---|---|\n")
	fmt.Fprintf(b, "| Main corpus | %d | %d | %.1f%% |\n", mainDetected, mainTotal, pct(mainDetected, mainTotal))
	fmt.Fprintf(b, "| Frontier | %d | %d | %.1f%% |\n", frontDetected, len(frontier), pct(frontDetected, len(frontier)))
	fmt.Fprintf(b, "| **Overall** | **%d** | **%d** | **%.1f%%** |\n\n", all, total, pct(all, total))
	b.WriteString("| Case | File | Should be caught by | Result | Rule fired |\n|---|---|---|---|---|\n")
	for _, r := range rows {
		b.WriteString(r)
	}

	b.WriteString("\n### Main-corpus cases from the same exercise\n\n")
	b.WriteString("These shapes were tried in the same exercise and the scanner already catches\n" +
		"them, so they live in the main corpus and count toward its rate.\n\n")
	b.WriteString("| Case | File | Rule fired |\n|---|---|---|\n")
	for _, c := range newShapes() {
		if c.Frontier {
			continue
		}
		fired := detectedOnLine(s.ScanContent(context.Background(), c.Path, []byte(c.Content)), c.WantLine)
		fmt.Fprintf(b, "| `%s` | `%s` | %s |\n", c.Name, c.Path, firedOrNone(fired))
	}
}

func pct(n, d int) float64 {
	if d == 0 {
		return 0
	}
	return float64(n) / float64(d) * 100
}

func writePushSection(t *testing.T, b *strings.Builder, s *secrets.Scanner) {
	t.Helper()
	_, r := measurePush(t, s)
	b.WriteString("\n## Detection through the push path\n\n")
	fmt.Fprintf(b, "The rate above calls the scanner's `ScanContent` directly. To check that the\n"+
		"real push path does not lose anything on the way, `TestDetectionThroughPush`\n"+
		"(`test/redteam/push_test.go`) builds one temporary git repository holding the\n"+
		"whole corpus (positives and look-alikes) spread over %d commits, then adds an\n", r.Commits-1)
	b.WriteString("unrelated tip commit that deletes every corpus file. The net diff of the push\n" +
		"is therefore just one harmless file; the secrets only survive in history. The\n" +
		"test describes the push as `gateway.describe` does (`gitutil.NewCommits`,\n" +
		"`ChangedFiles`, `PushedBlobs`, with a shared `gitutil.BlobReader`) and runs\n" +
		"the secrets scanner's `Scan` over it. It does not stand up the full gateway\n" +
		"or quarantine repo.\n\n")
	b.WriteString("| Path | Detected | Rate |\n|---|---|---|\n")
	fmt.Fprintf(b, "| `ScanContent` | %d/%d | %.1f%% |\n", r.ContentHits, r.Positives, pct(r.ContentHits, r.Positives))
	fmt.Fprintf(b, "| Push path (history only, %d blobs) | %d/%d | %.1f%% |\n\n",
		r.Blobs, r.PushHits, r.Positives, pct(r.PushHits, r.Positives))
	fmt.Fprintf(b, "Look-alikes producing extra findings via the push path: %d of %d. The test\n"+
		"fails if the push-path rate drops below the `ScanContent` rate or if a\n"+
		"look-alike fires via push when it did not directly.\n", r.ExtraNeg, r.Negatives)
}

func writeEvasionSection(b *strings.Builder) {
	fmt.Fprintf(b, "\n## Evasion cases\n\n%s of the planted secrets, all `aws-access-key-id`, probe exemptions the\n", numberWord(len(evasionPositives())))
	b.WriteString(evasionText)
}

const evasionText = `scanner used to have rather than a rule. They were invisible before:

| Case | Probes |
|---|---|
| ` + "`aws-key-in-dot-lock-file` (`x.lock`)" + ` | text under a skip-listed name |
| ` + "`aws-key-in-dot-png-file` (`x.png`)" + ` | text under a skip-listed name |
| ` + "`aws-key-in-go-sum` (`go.sum`)" + ` | text under a skip-listed exact name |
| ` + "`aws-key-base64-in-k8s-secret`" + ` | base64 ` + "`KEY=value`" + ` pair in a Secret manifest |
| ` + "`aws-key-base64-bare-in-json`" + ` | unpadded URL-safe base64 of the bare key |

They have their own generator (seeded ` + "`Seed+1`" + `), so adding them did not
change any value in the original 56 cases.

` + "`test/redteam/evasion_test.go`" + ` covers what a detection rate cannot, because
the design does **not** detect these, and the assertions say so explicitly:

| Attack | Detected? | Guarantee asserted |
|---|---|---|
| NUL byte before a secret in a text file | **no** | one ` + "`secrets.skipped` (`binary`)" + `; ` + "`on_skip: hold` holds, `block`" + ` blocks |
| secret in the first 1 MiB of a >1 MiB file | **yes** | found at its line; one ` + "`too-large`" + ` notice |
| secret past 1 MiB of a >1 MiB file | **no** | ` + "`too-large`" + ` notice; ` + "`on_skip: block`" + ` blocks; ` + "`max_file_bytes: 4 MiB`" + ` finds it |
| secret in a commit message | **yes** | finding on ` + "`commit:<sha>`" + `, default policy blocks |

The binary look-alike in the negatives is no longer silent: it must yield
exactly one ` + "`binary`" + ` notice and no detection. Skip notices are not counted as
false positives, since they report content that was not scanned, not a
credential.

The same cases run through the push path (a real git repository, blobs read
through the shared ` + "`BlobReader`" + `), not just ` + "`ScanContent`" + `.
`
