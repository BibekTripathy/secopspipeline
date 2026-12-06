package secrets

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var prefilterScanLines = []string{
	`key := "AKIAIOSFODNN7EXAMPLE"`,
	`aws_secret_access_key = "abcdefghij0123456789ABCDEFGHIJ0123456789"`,
	`token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"`,
	`password: "correct-horse-battery"`,
	`-----BEGIN RSA PRIVATE KEY-----`,
	`custom foo12345 here`,
	`eyJhbGciOiJIUzI1NiIs.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1g`,
	`nothing to see`,
	``,
}

// oracleFindings is what scanning lines with rules must yield, computed the
// old way: every rule is tried, filtered by the naive mayMatch, in order.
func oracleFindings(rules []Rule, lines []string) []string {
	var out []string
	for n, line := range lines {
		lower := appendLower(nil, line)
		for _, r := range rules {
			if !r.mayMatch(lower) {
				continue
			}
			if m := r.Pattern.FindStringSubmatch(line); len(m) >= 2 {
				out = append(out, strconv.Itoa(n+1)+":"+r.ID)
			}
		}
	}
	return out
}

func scannedFindings(s *Scanner, lines []string) []string {
	var out []string
	for _, f := range s.ScanContent(context.Background(), "app.go", []byte(strings.Join(lines, "\n"))) {
		out = append(out, strconv.Itoa(f.Line)+":"+f.RuleID)
	}
	return out
}

func customRule() Rule {
	// Built outside the default list: Literals set but the unexported
	// literals nil, so it must always run.
	return Rule{ID: "custom", Description: "custom", Pattern: regexp.MustCompile(`(foo[0-9]+)`), Literals: []string{"foo"}}
}

func TestScannerPrefilterFollowsRules(t *testing.T) {
	sets := map[string][]Rule{
		"default":         DefaultRules,
		"default prefix":  DefaultRules[:3],
		"default suffix":  DefaultRules[1:],
		"default clone":   slices.Clone(DefaultRules),
		"custom only":     {customRule()},
		"default+custom":  append(slices.Clone(DefaultRules), customRule()),
		"custom+default3": append([]Rule{customRule()}, DefaultRules[:3]...),
		"empty":           {},
		"nil":             nil,
	}
	for name, rules := range sets {
		t.Run(name, func(t *testing.T) {
			s := New(nil)
			s.Rules = rules
			want := oracleFindings(rules, prefilterScanLines)
			for pass := 0; pass < 2; pass++ { // second pass uses the cache
				if got := scannedFindings(s, prefilterScanLines); !slices.Equal(got, want) {
					t.Errorf("pass %d: findings %v, want %v", pass, got, want)
				}
			}
		})
	}
}

// TestScannerRulesReassigned reuses one Scanner across rule sets, as the
// cache is keyed on the slice and must never serve a stale automaton.
func TestScannerRulesReassigned(t *testing.T) {
	s := New(nil)
	order := [][]Rule{
		DefaultRules, DefaultRules[:3], {customRule()}, DefaultRules,
		append(slices.Clone(DefaultRules), customRule()), DefaultRules[:3], nil,
	}
	for i, rules := range order {
		s.Rules = rules
		want := oracleFindings(rules, prefilterScanLines)
		if got := scannedFindings(s, prefilterScanLines); !slices.Equal(got, want) {
			t.Errorf("step %d: findings %v, want %v", i, got, want)
		}
	}
}

func TestScannerZeroValue(t *testing.T) {
	s := &Scanner{Rules: DefaultRules}
	want := oracleFindings(DefaultRules, prefilterScanLines)
	if got := scannedFindings(s, prefilterScanLines); !slices.Equal(got, want) {
		t.Errorf("findings %v, want %v", got, want)
	}
	if s2 := (&Scanner{}); len(scannedFindings(s2, prefilterScanLines)) != 0 {
		t.Error("a scanner with no rules reported findings")
	}
}

// TestScannerPrefilterBuildErrorFallsBack: when the prefilter cannot be built
// every rule is a candidate, so nothing is dropped, and the failure is cached.
func TestScannerPrefilterBuildErrorFallsBack(t *testing.T) {
	builds := 0
	s := New(nil)
	s.Rules = append(slices.Clone(DefaultRules), customRule())
	s.buildPrefilter = func([]Rule) (*prefilter, error) {
		builds++
		return nil, errors.New("boom")
	}
	// With every rule a candidate the regexes alone decide, which for these
	// lines is the same as the oracle (the literals are genuinely required).
	want := oracleFindings(s.Rules, prefilterScanLines)
	for pass := 0; pass < 3; pass++ {
		if got := scannedFindings(s, prefilterScanLines); !slices.Equal(got, want) {
			t.Errorf("pass %d: findings %v, want %v", pass, got, want)
		}
	}
	if builds != 1 {
		t.Errorf("prefilter build attempted %d times, want 1 (failure is cached)", builds)
	}
	// A fallback scan must find a rule even if the prefilter would have hidden
	// it: a rule whose literal does not occur in its own matches.
	bad := Rule{ID: "bad", Pattern: regexp.MustCompile(`(foo[0-9]+)`), Literals: []string{"nope"}}
	bad.literals = [][]byte{[]byte("nope")}
	s2 := &Scanner{Rules: []Rule{bad}, MaxFileBytes: 1 << 20}
	if got := scannedFindings(s2, []string{"foo123"}); len(got) != 0 {
		t.Fatalf("setup: prefilter should hide the rule, got %v", got)
	}
	s3 := &Scanner{Rules: []Rule{bad}, MaxFileBytes: 1 << 20,
		buildPrefilter: func([]Rule) (*prefilter, error) { return nil, errors.New("boom") }}
	if got := scannedFindings(s3, []string{"foo123"}); !slices.Equal(got, []string{"1:bad"}) {
		t.Errorf("fallback findings %v, want [1:bad]", got)
	}
}

// TestPrefilterCacheIdentity pins the identity check: same first element and
// length reuse the entry; either one differing rebuilds.
func TestPrefilterCacheIdentity(t *testing.T) {
	builds := 0
	s := &Scanner{buildPrefilter: func(r []Rule) (*prefilter, error) { builds++; return newPrefilter(r) }}
	a := append(slices.Clone(DefaultRules), customRule())
	step := func(rules []Rule, wantBuilds int) {
		t.Helper()
		s.Rules = rules
		s.prefilterFor()
		if builds != wantBuilds {
			t.Errorf("builds = %d, want %d", builds, wantBuilds)
		}
	}
	step(a, 1)
	step(a, 1)
	step(a[:len(a)-1], 2) // same first element, shorter
	step(a[1:], 3)        // different first element
	step(a[1:], 3)
	step(DefaultRules, 3) // default never touches the cache
	step(a, 4)
}

func TestPrefilterDefaultIdentity(t *testing.T) {
	s := &Scanner{Rules: DefaultRules}
	if _, p := s.prefilterFor(); p != defaultPrefilter {
		t.Error("DefaultRules did not get defaultPrefilter")
	}
	s.Rules = DefaultRules[:len(DefaultRules)-1]
	if _, p := s.prefilterFor(); p == defaultPrefilter || p == nil {
		t.Error("a shorter slice of DefaultRules must get its own prefilter")
	}
	s.Rules = slices.Clone(DefaultRules)
	if _, p := s.prefilterFor(); p == defaultPrefilter || p == nil {
		t.Error("a copy of DefaultRules must get its own prefilter")
	}
}

// TestPrefilterDefaultRulesReassigned: reassigning the DefaultRules variable
// itself must not hand the new slice the automaton built at init for the old
// one, whose rule indexes no longer line up.
func TestPrefilterDefaultRulesReassigned(t *testing.T) {
	saved := DefaultRules
	t.Cleanup(func() { DefaultRules = saved })

	extra := Rule{ID: "test-extra", Pattern: regexp.MustCompile(`zz-(\w{8})`)}
	DefaultRules = append(slices.Clone(saved), extra)
	s := New(nil)
	if _, p := s.prefilterFor(); p == defaultPrefilter {
		t.Fatal("a reassigned DefaultRules got the prefilter built for the original slice")
	}
	got := s.ScanContent(context.Background(), "a.txt", []byte("x = zz-abcdefgh\n"))
	found := false
	for _, f := range got {
		found = found || f.RuleID == "test-extra"
	}
	if !found {
		t.Errorf("the appended rule never ran; findings: %v", got)
	}
}

// TestMatcherLineAllocs: the per-line cost of the prefilter is zero
// allocations on a line that matches nothing.
func TestMatcherLineAllocs(t *testing.T) {
	s := New(nil)
	r := s.newRun()
	m := &matcher{s: s, r: r}
	line := `func main() { fmt.Println("hello, world") }`
	m.line(line, 1, "") // grow the reused buffers
	if n := testing.AllocsPerRun(200, func() { m.line(line, 1, "") }); n != 0 {
		t.Errorf("allocs per no-match line = %v, want 0", n)
	}
}
