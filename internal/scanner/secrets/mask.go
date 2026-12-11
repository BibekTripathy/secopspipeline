package secrets

import (
	"encoding/base64"
	"sort"
	"strings"
)

// Mask returns s with every credential the default rule set recognises
// replaced by Redact(match). It is how text that is not scanned content but
// is still shown to people -- a ref name, a commit author, an error message --
// is made safe to record: the same rules that decide a push is held decide
// what is hidden, so what the scanner reported is never printed raw next to
// its own finding.
//
// Each rule's capture group is the secret, as in a scan, so surrounding text
// stays readable. A base64 run that decodes to text containing a credential is
// masked whole, as the scanner would report it. Mask never fails and is
// idempotent: Redact keeps a masked value's first and last four characters
// and fills the middle with '*', so masking masked text changes nothing.
//
// The raw match does not leave this package except through Redact.
func Mask(s string) string {
	if s == "" {
		return s
	}
	type span struct{ start, end int }
	var spans []span

	for _, rule := range DefaultRules {
		for _, m := range rule.Pattern.FindAllStringSubmatchIndex(s, -1) {
			if len(m) >= 4 && m[2] >= 0 && m[3] > m[2] {
				if rule.Ignore != nil && rule.Ignore(s[m[2]:m[3]]) {
					continue
				}
				spans = append(spans, span{m[2], m[3]})
			}
		}
	}
	for _, r := range encodedRuns(s) {
		spans = append(spans, span{r[0], r[1]})
	}
	if len(spans) == 0 {
		return s
	}

	// Merge overlaps so one stretch of text is redacted once.
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})
	merged := spans[:1]
	for _, sp := range spans[1:] {
		last := &merged[len(merged)-1]
		if sp.start < last.end {
			if sp.end > last.end {
				last.end = sp.end
			}
			continue
		}
		merged = append(merged, sp)
	}

	var b strings.Builder
	pos := 0
	for _, sp := range merged {
		b.WriteString(s[pos:sp.start])
		b.WriteString(Redact(s[sp.start:sp.end]))
		pos = sp.end
	}
	b.WriteString(s[pos:])
	return b.String()
}

// encodedRuns returns the [start,end) offsets of base64 runs in s that decode
// to text a rule matches, using the same run and text tests as the scanner.
func encodedRuns(s string) [][2]int {
	var out [][2]int
	for i := 0; i < len(s); {
		if !b64Alphabet[s[i]] {
			i++
			continue
		}
		j := i
		urlSafe := false
		for j < len(s) && b64Alphabet[s[j]] {
			if c := s[j]; c == '-' || c == '_' {
				urlSafe = true
			}
			j++
		}
		start, run := i, s[i:j]
		i = j
		if len(run) < minEncodedRun || len(run) > maxEncodedRun {
			continue
		}
		if len(run)%4 == 1 {
			run = run[:len(run)-1]
		}
		enc := base64.RawStdEncoding
		if urlSafe {
			enc = base64.RawURLEncoding
		}
		dec, err := enc.DecodeString(run)
		if err != nil || !looksLikeText(dec) {
			continue
		}
		if matchesAnyRule(string(dec)) {
			out = append(out, [2]int{start, start + len(run)})
		}
	}
	return out
}

func matchesAnyRule(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		for _, rule := range DefaultRules {
			if _, ok := rule.find(line); ok {
				return true
			}
		}
	}
	return false
}
