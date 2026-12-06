package secrets

import (
	"context"
	"crypto/sha256"
	"sort"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
)

// Verification reason codes, stored in Metadata["verification_reason"].
const (
	// VerifyDisabled: no verifier is configured.
	VerifyDisabled = "disabled"
	// VerifyNoProvider: no enabled provider handles the rule.
	VerifyNoProvider = "no_provider"
	// VerifyProvider: a definitive answer from the provider.
	VerifyProvider = "provider"
	// VerifyCached: the answer came from the verifier's cache.
	VerifyCached = "cached"
	// VerifyError: the check failed (transport error, unexpected response).
	VerifyError = "error"
	// VerifyTimeout: the per-call timeout expired.
	VerifyTimeout = "timeout"
	// VerifyRateLimited: the shared rate limiter had no token.
	VerifyRateLimited = "rate_limited"
	// VerifyPushCap: the per-push call cap was reached.
	VerifyPushCap = "push_cap"
	// VerifyPushDeadline: the per-push verification budget ran out.
	VerifyPushDeadline = "push_deadline"
	// VerifyMissingPair: a companion secret was not in the same blob.
	VerifyMissingPair = "missing_pair"
)

// MetaVerificationReason is the Metadata key holding the reason code.
const MetaVerificationReason = "verification_reason"

// Candidate is one matched credential to check. Secret and Companions hold
// raw secrets: they exist only in memory during a scan and must never be
// logged, cached, put in an error, or copied into a finding.
type Candidate struct {
	RuleID string
	Secret string
	// Companions are the other matches in the same blob (file content,
	// commit message, or metadata value), keyed by rule ID, nearest first.
	Companions map[string][]string
}

// Result is the verdict for one candidate.
type Result struct {
	Status finding.Verification // Verified, Unverified or Unknown (never None)
	Reason string               // one of the Verify* reason codes
}

// Verifier checks a push's candidates. VerifyAll returns one Result per
// candidate, in order, and must return within ctx; it never fails: problems
// become Unknown with a reason.
//
// Verification sends the credential to a third party, so a Verifier is only
// ever configured by an explicit opt-in.
type Verifier interface {
	VerifyAll(ctx context.Context, cs []Candidate) []Result
}

// Pairing: an AWS secret access key is only checkable together with its
// access key id, so the secret-key finding shares the verdict of the key id
// it sits nearest to in the same blob.
const (
	ruleAWSKeyID  = "aws-access-key-id"
	ruleAWSSecret = "aws-secret-access-key"
)

// maxCompanions bounds how many companions per rule a candidate carries.
const maxCompanions = 3

// hit is one pattern match, kept in memory only so it can be verified after
// the scan. The raw secret is never stored in the finding.
type hit struct {
	fi     int // index of the finding in run.out
	rule   string
	secret string
	blob   int
	line   int
}

// run collects the findings and the side table of matches for one Scan.
type run struct {
	// rules, pf and cand are resolved once per scan (Scanner.newRun): the
	// rule set, the prefilter built for exactly that slice (nil: every rule
	// runs), and the reused per-rule candidate flags.
	rules []Rule
	pf    *prefilter
	cand  []bool

	out   []finding.Finding
	hits  []hit
	blobs int
}

func (r *run) newBlob() int {
	r.blobs++
	return r.blobs - 1
}

// finish runs the verification pass. A nil verifier marks every secrets
// finding Unknown/disabled. Skip notices carry no hit and are untouched.
func (r *run) finish(ctx context.Context, rules []Rule, v Verifier) {
	if len(r.hits) == 0 {
		return
	}
	if v == nil {
		r.markAll(VerifyDisabled)
		return
	}

	cands, candOf := r.candidates(rules)
	results := v.VerifyAll(ctx, cands)

	res := make([]Result, len(r.hits))
	for i := range r.hits {
		res[i] = pick(results, candOf[i])
	}
	r.pair(res)
	for i, h := range r.hits {
		r.apply(h.fi, res[i])
	}
}

// markAll gives every secrets finding Unknown with the reason.
func (r *run) markAll(reason string) {
	for _, h := range r.hits {
		r.apply(h.fi, Result{Status: finding.VerificationUnknown, Reason: reason})
	}
}

// pick returns results[i], or Unknown/error when the verifier broke its
// contract (short result, or a status that is not one of the three).
func pick(results []Result, i int) Result {
	if i < 0 || i >= len(results) || !results[i].Status.Valid() {
		return Result{Status: finding.VerificationUnknown, Reason: VerifyError}
	}
	r := results[i]
	if r.Reason == "" {
		r.Reason = VerifyProvider
	}
	return r
}

// apply records a verdict on a finding. It only ever raises severity.
func (r *run) apply(fi int, res Result) {
	f := &r.out[fi]
	f.Verification = res.Status
	if f.Metadata == nil {
		f.Metadata = map[string]string{}
	}
	f.Metadata[MetaVerificationReason] = res.Reason
	if res.Status == finding.VerificationVerified && f.Severity < finding.SeverityCritical {
		f.Severity = finding.SeverityCritical
	}
}

// segments returns the [lo,hi) hit ranges, one per blob. Hits are appended
// blob by blob, so a blob's hits are contiguous.
func (r *run) segments() [][2]int {
	var segs [][2]int
	for lo := 0; lo < len(r.hits); {
		hi := lo + 1
		for hi < len(r.hits) && r.hits[hi].blob == r.hits[lo].blob {
			hi++
		}
		segs = append(segs, [2]int{lo, hi})
		lo = hi
	}
	return segs
}

// candidates builds the deduplicated candidate list for the whole push and
// the candidate index of every hit.
func (r *run) candidates(rules []Rule) ([]Candidate, []int) {
	verifiable := map[string]bool{}
	for _, rule := range rules {
		if rule.Verifiable {
			verifiable[rule.ID] = true
		}
	}

	var cands []Candidate
	candOf := make([]int, len(r.hits))
	seen := map[[sha256.Size]byte]int{}

	for _, seg := range r.segments() {
		byRule := map[string][]int{} // hit indexes by rule, in line order
		for i := seg[0]; i < seg[1]; i++ {
			byRule[r.hits[i].rule] = append(byRule[r.hits[i].rule], i)
		}
		for i := seg[0]; i < seg[1]; i++ {
			h := r.hits[i]
			c := Candidate{RuleID: h.rule, Secret: h.secret}
			if verifiable[h.rule] {
				c.Companions = r.companions(byRule, i)
			}
			k := candidateKey(c)
			idx, ok := seen[k]
			if !ok {
				idx = len(cands)
				cands = append(cands, c)
				seen[k] = idx
			}
			candOf[i] = idx
		}
	}
	return cands, candOf
}

// companions gathers, for hit i, the nearest other matches in its blob by
// rule ID: up to maxCompanions distinct secrets per rule, nearest line first.
func (r *run) companions(byRule map[string][]int, i int) map[string][]string {
	var out map[string][]string
	for rule, idxs := range byRule {
		near := r.nearest(idxs, i, maxCompanions)
		if len(near) == 0 {
			continue
		}
		var vals []string
		for _, j := range near {
			s := r.hits[j].secret
			dup := false
			for _, v := range vals {
				if v == s {
					dup = true
					break
				}
			}
			if !dup && !(rule == r.hits[i].rule && s == r.hits[i].secret) {
				vals = append(vals, s)
			}
		}
		if len(vals) == 0 {
			continue
		}
		if out == nil {
			out = map[string][]string{}
		}
		out[rule] = vals
	}
	return out
}

// nearest returns up to k entries of idxs (hit indexes of one rule in one
// blob, ordered by line), excluding hit self, nearest line first. Ties go to
// the earlier hit.
func (r *run) nearest(idxs []int, self, k int) []int {
	line := r.hits[self].line
	pos := sort.Search(len(idxs), func(p int) bool { return r.hits[idxs[p]].line >= line })
	l, rt := pos-1, pos
	var out []int
	for len(out) < k {
		for l >= 0 && idxs[l] == self {
			l--
		}
		for rt < len(idxs) && idxs[rt] == self {
			rt++
		}
		lok, rok := l >= 0, rt < len(idxs)
		switch {
		case !lok && !rok:
			return out
		case lok && (!rok || line-r.hits[idxs[l]].line <= r.hits[idxs[rt]].line-line):
			out = append(out, idxs[l])
			l--
		default:
			out = append(out, idxs[rt])
			rt++
		}
	}
	return out
}

// pair copies the verdict of each access key id to the secret-key finding it
// is paired with: the nearest key id in the same blob. A secret key with no
// key id keeps its own result.
func (r *run) pair(res []Result) {
	for _, seg := range r.segments() {
		var ids []int
		for i := seg[0]; i < seg[1]; i++ {
			if r.hits[i].rule == ruleAWSKeyID {
				ids = append(ids, i)
			}
		}
		if len(ids) == 0 {
			continue
		}
		for i := seg[0]; i < seg[1]; i++ {
			if r.hits[i].rule != ruleAWSSecret {
				continue
			}
			if near := r.nearest(ids, i, 1); len(near) == 1 {
				res[i] = res[near[0]]
			}
		}
	}
}

// candidateKey fingerprints a candidate for in-scan deduplication.
func candidateKey(c Candidate) [sha256.Size]byte {
	h := sha256.New()
	w := func(s string) {
		var n [8]byte
		for i, l := 0, len(s); i < 8; i++ {
			n[i] = byte(l >> (8 * i))
		}
		h.Write(n[:])
		h.Write([]byte(s))
	}
	w(c.RuleID)
	w(c.Secret)
	rules := make([]string, 0, len(c.Companions))
	for r := range c.Companions {
		rules = append(rules, r)
	}
	sort.Strings(rules)
	for _, r := range rules {
		w(r)
		for _, s := range c.Companions[r] {
			w(s)
		}
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}
