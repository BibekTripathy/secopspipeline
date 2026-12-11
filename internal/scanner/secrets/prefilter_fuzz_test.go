package secrets

import (
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/test/redteam"
)

// stressRules overlap and nest their literals far more than the real ones,
// so the fuzzer exercises the cases where an automaton can differ from
// bytes.Contains: self-overlap, suffix and substring literals, a literal
// shared by two rules, an empty literal and a rule with none.
func stressRules() []Rule {
	return []Rule{
		synthRule("a", "a"),
		synthRule("aa", "aa"),
		synthRule("aaa", "aaa"),
		synthRule("key", "key", "apikey"),
		synthRule("ey", "ey", "eyj"),
		synthRule("aws", "akia", "aws", "kiaw"),
		synthRule("shared1", "key", "token"),
		synthRule("shared2", "token"),
		synthRule("empty", "zzz", ""),
		synthRule("none"),
	}
}

// fuzzSeedLines gathers every line the fuzz test and its regression run
// start from.
func fuzzSeedLines() []string {
	seeds := []string{
		"", "\x00", "\xff\xfe\x80", "pässwörd=密码", "AKIAWS_SECRET_ACCESS_KEY",
		"aaaa", "akiaws", "eyjeyj", "apikey", "tokenkeytoken",
		// A minified-style line of about 4 KB.
		strings.Repeat(`var a=function(e){return e.key||"x"},b={ey:1};`, 90),
	}
	// TestPrefiltersDoNotHideMatches samples (copied, that test is not edited).
	seeds = append(seeds,
		`key := "AKIAIOSFODNN7EXAMPLE"`,
		`ASIAIOSFODNN7EXAMPLE`,
		`aws_secret_access_key = "abcdefghij0123456789ABCDEFGHIJ0123456789"`,
		`AWS.SECRET.ACCESS.KEY = "abcdefghij0123456789ABCDEFGHIJ0123456789"`,
		`token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"`,
		`gho_1234567890abcdefghijklmnopqrstuvwxyz`,
		`sqg_`+strings.Repeat("a", 43),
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
	)
	for _, tc := range prefilterCases {
		seeds = append(seeds, tc.lines...)
	}
	// Every line of every red-team case (test/redteam does not import this
	// package outside its tests, so there is no import cycle).
	for _, c := range redteam.Build() {
		seeds = append(seeds, strings.Split(c.Content, "\n")...)
	}
	// Frontier shapes have no rule yet; seeding them gives a future rule's
	// prefilter literals coverage from the start.
	for _, c := range redteam.Frontier() {
		seeds = append(seeds, strings.Split(c.Content, "\n")...)
	}
	return seeds
}

// FuzzMatchesNaive checks that the Aho-Corasick prefilter selects exactly the
// rules the naive bytes.Contains check selects, for DefaultRules and for a
// synthetic rule set with overlapping and nested literals.
func FuzzMatchesNaive(f *testing.F) {
	for _, s := range fuzzSeedLines() {
		f.Add([]byte(s))
	}
	stress := stressRules()
	stressPF, err := newPrefilter(stress)
	if err != nil {
		f.Fatal(err)
	}
	sets := []struct {
		name  string
		rules []Rule
		pf    *prefilter
	}{
		{"default", DefaultRules, defaultPrefilter},
		{"stress", stress, stressPF},
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		lower := appendLower(nil, string(line))
		for _, set := range sets {
			cand := make([]bool, len(set.rules))
			set.pf.candidates(lower, cand, nil)
			for i, r := range set.rules {
				if want := r.mayMatch(lower); cand[i] != want {
					t.Fatalf("%s rule %s on %q: prefilter=%v, naive=%v", set.name, r.ID, line, cand[i], want)
				}
			}
		}
	})
}
