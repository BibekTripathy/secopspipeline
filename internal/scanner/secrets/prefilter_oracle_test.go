package secrets

import "bytes"

// mayMatch reports whether a lowercased line could possibly match. A rule
// with no prefilter always runs.
//
// This is the naive prefilter (bytes.Contains per literal), kept as the test
// oracle for the Aho-Corasick prefilter that replaced it in production.
func (r Rule) mayMatch(lowerLine []byte) bool {
	if len(r.literals) == 0 {
		return true
	}
	for _, lit := range r.literals {
		if bytes.Contains(lowerLine, lit) {
			return true
		}
	}
	return false
}
