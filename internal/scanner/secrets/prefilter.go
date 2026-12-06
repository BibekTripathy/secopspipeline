package secrets

import "bytes"

// prefilter decides, for one lowercased line, which rules may match: one pass
// of an Aho-Corasick automaton over every literal of every rule, instead of
// bytes.Contains per literal per rule.
type prefilter struct {
	nRules int
	set    literalSet
	// owners[id] lists the rule indexes whose literals include pattern id.
	// Identical literals across rules share one pattern id.
	owners [][]int
	// always lists rules with no literals, or with an empty literal; they
	// are candidates on every line.
	always []int
}

// newPrefilter builds the prefilter from each rule's unexported literals,
// exactly the bytes the naive check (Rule.mayMatch, kept as the test oracle)
// reads, so rules built outside the package (nil literals) are "always"
// rules.
func newPrefilter(rules []Rule) (*prefilter, error) {
	p := &prefilter{nRules: len(rules)}
	ids := map[string]int{}
	var lits [][]byte
	for i, r := range rules {
		always := len(r.literals) == 0
		for _, l := range r.literals {
			if len(l) == 0 {
				always = true
			}
		}
		if always {
			p.always = append(p.always, i)
			continue
		}
		for _, l := range r.literals {
			id, ok := ids[string(l)]
			if !ok {
				id = len(lits)
				ids[string(l)] = id
				lits = append(lits, bytes.Clone(l))
				p.owners = append(p.owners, nil)
			}
			if o := p.owners[id]; len(o) == 0 || o[len(o)-1] != i {
				p.owners[id] = append(o, i)
			}
		}
	}
	set, err := newLiteralSet(lits)
	if err != nil {
		return nil, err
	}
	p.set = set
	return p, nil
}

// candidates sets cand[i] to whether rules[i] may match lowerLine, for every
// i (len(cand) must equal len(rules)); buf is a reusable scratch slice and
// the grown slice is returned for reuse.
func (p *prefilter) candidates(lowerLine []byte, cand []bool, buf []int) []int {
	clear(cand)
	for _, i := range p.always {
		cand[i] = true
	}
	buf = p.set.appendPresent(buf[:0], lowerLine)
	for _, id := range buf {
		for _, i := range p.owners[id] {
			cand[i] = true
		}
	}
	return buf
}
