package redteam

import (
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// TestFrontierStaysMissed keeps the two sets honest: a frontier case that the
// scanner now detects has been fixed, and belongs in the main corpus where it
// is protected against regression.
func TestFrontierStaysMissed(t *testing.T) {
	s := secrets.New(nil)
	for _, c := range Frontier() {
		if rules := detectedOnLine(scanCase(t, s, c), c.WantLine); len(rules) > 0 {
			t.Errorf("frontier case %s is detected on line %d by %v: move it into the main corpus (mk, WantRule = that rule)",
				c.Name, c.WantLine, rules)
		}
	}
}

func TestFrontierCasesAreWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range append(Build(), Frontier()...) {
		if c.Name == "" {
			t.Error("a case has no name")
		}
		if seen[c.Name] {
			t.Errorf("duplicate case name %q", c.Name)
		}
		seen[c.Name] = true
	}
	for _, c := range Frontier() {
		if !c.Frontier {
			t.Errorf("%s: not marked Frontier", c.Name)
		}
		if c.WantLine == 0 {
			t.Errorf("%s: planted value is not present in the content", c.Name)
		}
		if c.WantRule == "" {
			t.Errorf("%s: no WantRule", c.Name)
		}
	}
	for _, c := range Positives() {
		if c.Frontier {
			t.Errorf("frontier case %s appears in Positives()", c.Name)
		}
	}
}

// TestFrontierLogsRate reports the rate over both sets. It is informational:
// the enforced floor applies to the main corpus only.
func TestFrontierLogsRate(t *testing.T) {
	s := secrets.New(nil)
	var main, front int
	for _, c := range Positives() {
		if hasRule(scanCase(t, s, c), c.WantRule) {
			main++
		}
	}
	for _, c := range Frontier() {
		if len(detectedOnLine(scanCase(t, s, c), c.WantLine)) > 0 {
			front++
		}
	}
	total := len(Positives()) + len(Frontier())
	t.Logf("main corpus: %d/%d; frontier: %d/%d", main, len(Positives()), front, len(Frontier()))
	t.Logf("overall detection across both sets: %d/%d = %.1f%%",
		main+front, total, float64(main+front)/float64(total)*100)
}
