package secrets

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

// naiveSet is the reference literalSet: bytes.Contains per literal.
type naiveSet struct{ lits [][]byte }

func (n naiveSet) appendPresent(dst []int, line []byte) []int {
	for i, l := range n.lits {
		if bytes.Contains(line, l) {
			dst = append(dst, i)
		}
	}
	return dst
}

// synthRule builds a Rule with the given literals the way init does.
func synthRule(id string, lits ...string) Rule {
	r := Rule{ID: id, Pattern: regexp.MustCompile(`(x)`), Literals: lits}
	for _, l := range lits {
		r.literals = append(r.literals, []byte(l))
	}
	return r
}

func sortedUnique(s []int) []int {
	s = slices.Clone(s)
	slices.Sort(s)
	return slices.Compact(s)
}

// checkLine asserts the prefilter equals mayMatch for every rule, and that a
// real literalSet over the rules' literals reports what naiveSet reports.
func checkLine(t *testing.T, rules []Rule, pf *prefilter, line string) {
	t.Helper()
	lower := appendLower(nil, line)
	cand := make([]bool, len(rules))
	for i := range cand {
		cand[i] = i%2 == 0 // stale values must be overwritten
	}
	pf.candidates(lower, cand, nil)
	for i, r := range rules {
		if want := r.mayMatch(lower); cand[i] != want {
			t.Errorf("line %q rule %s: candidate=%v, mayMatch=%v", line, r.ID, cand[i], want)
		}
	}

	var lits [][]byte
	for _, r := range rules {
		for _, l := range r.literals {
			if len(l) > 0 {
				lits = append(lits, l)
			}
		}
	}
	set, err := newLiteralSet(lits)
	if err != nil {
		t.Fatalf("newLiteralSet: %v", err)
	}
	got := sortedUnique(set.appendPresent(nil, lower))
	want := sortedUnique(naiveSet{lits}.appendPresent(nil, lower))
	if !slices.Equal(got, want) {
		t.Errorf("line %q: literalSet found %v, naive found %v", line, got, want)
	}
}

// prefilterCases is the table of TestPrefilterMatchesMayMatch; the fuzz test
// reuses its lines as seeds.
var prefilterCases = []struct {
	name  string
	rules []Rule
	lines []string
}{
	{
		name:  "overlapping akia and aws",
		rules: []Rule{synthRule("a", "akia"), synthRule("b", "aws")},
		lines: []string{"akiaws", "xakiawsx", "akia", "aws", "akaws", "aki aws"},
	},
	{
		name:  "default rules on akiaws",
		rules: DefaultRules,
		lines: []string{"AKIAWS_SECRET_ACCESS_KEY", "akiaws", "AKIAWSxxxx", "key=AKIA1234"},
	},
	{
		name:  "substring and suffix literals",
		rules: []Rule{synthRule("a", "key"), synthRule("b", "apikey")},
		lines: []string{"apikey", "key", "api", "myapikeyx", "ky"},
	},
	{
		name:  "ey inside eyj",
		rules: []Rule{synthRule("a", "ey"), synthRule("b", "eyj")},
		lines: []string{"eyjeyj", "ey", "eyj", "xeyx", "e y j"},
	},
	{
		name:  "self-overlapping a aa aaa",
		rules: []Rule{synthRule("a", "a"), synthRule("b", "aa"), synthRule("c", "aaa")},
		lines: []string{"aaaa", "a", "aa", "baab", "b", ""},
	},
	{
		name:  "match at line start and end",
		rules: []Rule{synthRule("a", "akia")},
		lines: []string{"akia12345", "12345akia", "akia", "xx akia", "akia xx", "aki", "kia"},
	},
	{
		name:  "default rules at start and end",
		rules: DefaultRules,
		lines: []string{"ghp_abc", "abc ghp_", "sk_live_", "x sk_test_", "eyj", "-----begin private key"},
	},
	{
		name:  "non-ascii utf8",
		rules: DefaultRules,
		lines: []string{"pässwörd", "密码 token", "pässword=secret", "密码 AKIA密码", "ünï password=x"},
	},
	{
		name:  "high bytes and NUL around and inside matches",
		rules: []Rule{synthRule("a", "akia"), synthRule("b", "aws"), synthRule("c", "token")},
		lines: []string{
			"ak\xffia", "\xffakia\xff", "ak\x00ia", "\x00akia\x00", "aw\x80s",
			"\x80\x81aws\xfe\xff", "tok\xe0en", "\xc3akia", "akia\xc3", "\x00\x00\x00",
			"a\xffk\xffi\xffa", "\xff\xff\xffaws",
		},
	},
	{
		name:  "mixed case via appendLower",
		rules: DefaultRules,
		lines: []string{"AkIa", "PRIVATE KEY", "Sk_LiVe_", "PaSsWoRd", "GHP_", "EyJ", "Xox"},
	},
	{
		name:  "empty line",
		rules: []Rule{synthRule("lit", "akia"), synthRule("none")},
		lines: []string{""},
	},
	{
		name:  "empty literal makes rule always a candidate",
		rules: []Rule{synthRule("a", "akia", ""), synthRule("b", "")},
		lines: []string{"", "nothing here", "akia"},
	},
	{
		name:  "one literal shared by two rules",
		rules: []Rule{synthRule("a", "token"), synthRule("b", "token", "other"), synthRule("c", "zzz")},
		lines: []string{"token", "other", "zzz", "none", "tokenzzz"},
	},
	{
		name:  "duplicate literal within one rule",
		rules: []Rule{synthRule("a", "foo", "foo", "bar")},
		lines: []string{"foo", "bar", "baz"},
	},
	{
		name:  "rule with no literals",
		rules: []Rule{synthRule("a"), synthRule("b", "akia")},
		lines: []string{"", "akia", "plain text"},
	},
	{
		name:  "externally built rule has nil literals",
		rules: []Rule{{ID: "ext", Pattern: regexp.MustCompile(`(x)`), Literals: []string{"x"}}, synthRule("b", "akia")},
		lines: []string{"", "akia", "x"},
	},
	{
		name:  "all always rules",
		rules: []Rule{synthRule("a"), synthRule("b", ""), synthRule("c")},
		lines: []string{"", "anything"},
	},
	{
		name:  "empty rule set",
		rules: nil,
		lines: []string{"", "anything"},
	},
}

func TestPrefilterMatchesMayMatch(t *testing.T) {
	for _, tt := range prefilterCases {
		t.Run(tt.name, func(t *testing.T) {
			pf, err := newPrefilter(tt.rules)
			if err != nil {
				t.Fatalf("newPrefilter: %v", err)
			}
			for _, line := range tt.lines {
				checkLine(t, tt.rules, pf, line)
			}
		})
	}
}

func TestPrefilterAlwaysRules(t *testing.T) {
	rules := []Rule{synthRule("none"), synthRule("empty", "x", ""), synthRule("lit", "akia")}
	pf, err := newPrefilter(rules)
	if err != nil {
		t.Fatal(err)
	}
	cand := make([]bool, len(rules))
	pf.candidates(nil, cand, nil)
	if want := []bool{true, true, false}; !slices.Equal(cand, want) {
		t.Errorf("empty line: got %v, want %v", cand, want)
	}
	pf.candidates([]byte("akia"), cand, nil)
	if want := []bool{true, true, true}; !slices.Equal(cand, want) {
		t.Errorf("akia line: got %v, want %v", cand, want)
	}
}

func TestPrefilterSharedLiteralOwners(t *testing.T) {
	rules := []Rule{synthRule("a", "token"), synthRule("b", "token", "other")}
	pf, err := newPrefilter(rules)
	if err != nil {
		t.Fatal(err)
	}
	if len(pf.owners) != 2 {
		t.Fatalf("want 2 deduplicated patterns, got %d", len(pf.owners))
	}
	cand := make([]bool, 2)
	pf.candidates([]byte("a token"), cand, nil)
	if !cand[0] || !cand[1] {
		t.Errorf("shared literal: got %v, want both candidates", cand)
	}
}

func TestNewLiteralSetRejectsEmptyLiteral(t *testing.T) {
	if _, err := newLiteralSet([][]byte{[]byte("a"), {}}); err == nil {
		t.Error("expected an error for an empty literal")
	}
	set, err := newLiteralSet(nil)
	if err != nil {
		t.Fatalf("empty list: %v", err)
	}
	if got := set.appendPresent(nil, []byte("anything")); len(got) != 0 {
		t.Errorf("empty set reported %v", got)
	}
}

func TestLiteralSetReportsEveryOverlap(t *testing.T) {
	lits := [][]byte{[]byte("akia"), []byte("aws"), []byte("kiaw")}
	set, err := newLiteralSet(lits)
	if err != nil {
		t.Fatal(err)
	}
	got := sortedUnique(set.appendPresent(nil, []byte("akiaws")))
	if want := []int{0, 1, 2}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// TestDefaultPrefilterKeepsSamples is the automaton version of
// TestPrefiltersDoNotHideMatches: a line a rule's pattern matches must be a
// candidate of defaultPrefilter. The list is copied from that test.
func TestDefaultPrefilterKeepsSamples(t *testing.T) {
	samples := []string{
		`key := "AKIAIOSFODNN7EXAMPLE"`,
		`ASIAIOSFODNN7EXAMPLE`,
		`aws_secret_access_key = "abcdefghij0123456789ABCDEFGHIJ0123456789"`,
		`AWS.SECRET.ACCESS.KEY = "abcdefghij0123456789ABCDEFGHIJ0123456789"`,
		`token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"`,
		`gho_1234567890abcdefghijklmnopqrstuvwxyz`,
		`sqg_` + strings.Repeat("a", 43),
		`xoxb-123456789012-abcdefghijklmnopqrstuvwx`,
		`sk_live_4eC39HqLyjWDarjtT1zdp7dcABCDEFGH`,
		`rk_test_4eC39HqLyjWDarjtT1zdp7dcABCDEFGH`,
		`AIzaSyB1234567890abcdefghijklmnopqrstuv`,
		`-----BEGIN RSA PRIVATE KEY-----`,
		`-----BEGIN PRIVATE KEY-----`,
		`eyJhbGciOiJIUzI1NiIs.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1g`,
		`password: "correct-horse-battery"`,
		`SECRET_KEY = "abcdefghijklmnopqrst"`,
		`"api_key": "abcdefghijklmnopqrst"`,
		`db.pwd="abcdefghijklmnop"`,
		`publishCredential="abcdefghijklmnopqrst"`,
	}
	// One generated line per rule added for Azure, npm, PyPI, Vault, Twilio,
	// SendGrid, Slack and Discord; built at run time (see newrules_test.go).
	for _, c := range newRuleCases() {
		samples = append(samples, c.line)
	}
	cand := make([]bool, len(DefaultRules))
	var buf []int
	for _, line := range samples {
		buf = defaultPrefilter.candidates(appendLower(nil, line), cand, buf)
		for i, rule := range DefaultRules {
			if rule.Pattern.FindStringSubmatch(line) != nil && !cand[i] {
				t.Errorf("rule %s matches %q but defaultPrefilter rejects it", rule.ID, line)
			}
		}
	}
}

func TestDefaultPrefilterConcurrent(t *testing.T) {
	lines := []string{"AKIAIOSFODNN7EXAMPLE", "nothing", "password: x", "-----BEGIN PRIVATE KEY-----", ""}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cand := make([]bool, len(DefaultRules))
			want := make([]bool, len(DefaultRules))
			var buf []int
			for n := 0; n < 500; n++ {
				line := appendLower(nil, lines[n%len(lines)])
				buf = defaultPrefilter.candidates(line, cand, buf)
				for i, r := range DefaultRules {
					want[i] = r.mayMatch(line)
				}
				if !slices.Equal(cand, want) {
					t.Errorf("line %q: got %v, want %v", line, cand, want)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestPrefilterNoAllocsOnNoMatch(t *testing.T) {
	line := appendLower(nil, "func main() { fmt.Println(\"hello, world\") }")
	cand := make([]bool, len(DefaultRules))
	buf := make([]int, 0, 16)
	buf = defaultPrefilter.candidates(line, cand, buf) // warm
	if n := testing.AllocsPerRun(100, func() {
		buf = defaultPrefilter.candidates(line, cand, buf)
	}); n != 0 {
		t.Errorf("candidates allocated %v times on a no-match line", n)
	}
}
