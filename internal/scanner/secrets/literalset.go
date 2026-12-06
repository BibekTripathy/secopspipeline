package secrets

import (
	"fmt"

	"github.com/coregx/ahocorasick"
)

// literalSet finds which of a fixed list of byte strings occur in a line.
// Implementations must report every literal present, including literals that
// overlap each other or contain one another, and must be safe for
// concurrent use.
type literalSet interface {
	// appendPresent appends to dst the index of every literal that occurs
	// in line. An index may appear more than once; order is unspecified.
	appendPresent(dst []int, line []byte) []int
}

// newLiteralSet builds the set. This is the only place the Aho-Corasick
// library is named, so it can be swapped without touching the scanner or tests.
//
// Matching is byte-exact and deliberately not case-folded: the caller
// lowercases ASCII in the line (appendLower) and every literal is already
// lowercase, so the automaton sees exactly the bytes bytes.Contains would.
// Empty literals are rejected; the prefilter treats them as "always" rules
// and never passes them here.
func newLiteralSet(lits [][]byte) (literalSet, error) {
	if len(lits) == 0 {
		// The library refuses an empty pattern list.
		return emptyLiteralSet{}, nil
	}
	for i, l := range lits {
		if len(l) == 0 {
			return nil, fmt.Errorf("secrets: empty literal at index %d", i)
		}
	}
	ac, err := ahocorasick.NewBuilder().AddPatterns(lits).Build()
	if err != nil {
		return nil, err
	}
	return acLiteralSet{ac: ac}, nil
}

// emptyLiteralSet never reports anything.
type emptyLiteralSet struct{}

func (emptyLiteralSet) appendPresent(dst []int, _ []byte) []int { return dst }

// acLiteralSet adapts an automaton, which is read-only after Build and so
// safe for concurrent use. Overlapping matching is required: leftmost
// non-overlapping matching could hide "aws" behind "akia" in "akiaws".
type acLiteralSet struct{ ac *ahocorasick.Automaton }

func (s acLiteralSet) appendPresent(dst []int, line []byte) []int {
	for _, m := range s.ac.FindAllOverlapping(line) {
		dst = append(dst, m.PatternID)
	}
	return dst
}
