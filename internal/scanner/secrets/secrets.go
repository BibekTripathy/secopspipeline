package secrets

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"path"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gitutil"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner"
)

// Skip reasons, used as the `reason` metadata of a secrets.skipped finding
// and as the label of gateway_scan_skipped_total.
const (
	// ReasonBinary: a NUL byte in the first 8000 bytes, git's own test.
	ReasonBinary = "binary"
	// ReasonTooLarge: the file exceeds the size limit. Only its first
	// MaxFileBytes were scanned.
	ReasonTooLarge = "too-large"
	// ReasonExtension: binary content under a name on the skip list
	// (*.png, *.pdf, ...), i.e. a skip that the file name explains.
	ReasonExtension = "skipped-extension"
)

// Reasons lists every skip reason, so metrics can publish all series from
// the start.
var Reasons = []string{ReasonBinary, ReasonTooLarge, ReasonExtension}

// Scanner implements scanner.Scanner for committed credentials.
//
// The scanner never skips content silently. Binary files and files cut at
// the size limit produce a secrets.skipped finding, because every quiet
// exemption is somewhere an attacker can hide a secret: name a text file
// x.png, put a NUL byte first, or pad it past the limit.
type Scanner struct {
	Rules []Rule
	// Verifier checks whether matched credentials are live, once per Scan.
	// Nil disables verification: every secrets finding is then reported
	// Unknown with reason "disabled". Severity is computed the same either
	// way; only a verified credential is raised, to critical.
	Verifier Verifier
	// MaxFileBytes is how much of a file is scanned. Generated bundles and
	// vendored blobs are the main source of false positives and of scan
	// time, so a credential is rarely worth looking for deep in a 10MB
	// file -- but the rest is reported, not ignored. Overridden per push
	// by Target.Secrets.
	MaxFileBytes int64
	// SkipPaths are basename globs of files expected to be binary or
	// generated. Matching one no longer exempts a file: text content is
	// still scanned, and only binary content is reported under
	// ReasonExtension. Overridden per push by Target.Secrets.
	SkipPaths []string

	// pf caches the prefilter built for a Rules slice other than
	// DefaultRules; see prefilterFor. The zero value is ready to use.
	pf atomic.Pointer[prefilterEntry]
	// buildPrefilter replaces newPrefilter in tests; nil means newPrefilter.
	buildPrefilter func([]Rule) (*prefilter, error)
}

// prefilterEntry is a prefilter together with the identity of the rule slice
// it was built for: the address of its first element and its length.
// p is nil when building failed, which means "every rule is a candidate".
type prefilterEntry struct {
	first *Rule
	n     int
	p     *prefilter
}

// sameRules reports whether rules is the slice an entry was built for.
func sameRules(first *Rule, n int, rules []Rule) bool {
	if len(rules) != n {
		return false
	}
	return n == 0 || &rules[0] == first
}

// prefilterFor returns the prefilter for s.Rules, and the rules it was built
// for, so the caller's loop and the candidate indexes cannot disagree.
//
// The identity check is the address of the first element plus the length:
// the DefaultRules slice as init saw it (or a slice sharing its backing array
// and length) uses the prefilter built at init; any other slice, including a
// later reassignment of DefaultRules itself, uses one cached on the Scanner
// and rebuilt when Rules is reassigned. If building fails the result is nil, and
// every rule is treated as a candidate: slower, never wrong.
func (s *Scanner) prefilterFor() ([]Rule, *prefilter) {
	rules := s.Rules
	if sameRules(defaultEntry.first, defaultEntry.n, rules) {
		return rules, defaultEntry.p
	}
	if e := s.pf.Load(); e != nil && sameRules(e.first, e.n, rules) {
		return rules, e.p
	}
	build := s.buildPrefilter
	if build == nil {
		build = newPrefilter
	}
	p, err := build(rules)
	if err != nil {
		p = nil
	}
	e := &prefilterEntry{n: len(rules), p: p}
	if len(rules) > 0 {
		e.first = &rules[0]
	}
	s.pf.Store(e)
	return rules, p
}

// newRun starts a scan: it resolves the prefilter once, so every matcher of
// the scan uses the same rules and automaton.
func (s *Scanner) newRun() *run {
	rules, p := s.prefilterFor()
	return &run{rules: rules, pf: p, cand: make([]bool, len(rules))}
}

// DefaultMaxFileBytes is the default per-file scan limit.
const DefaultMaxFileBytes = 1 << 20

// DefaultSkipGlobs is the built-in list of names expected to be binary or
// generated.
var DefaultSkipGlobs = []string{"*.min.js", "*.lock", "go.sum", "*.pdf", "*.png", "*.jpg"}

// New returns a scanner with the built-in rules and sensible limits.
func New(v Verifier) *Scanner {
	return &Scanner{
		Rules:        DefaultRules,
		Verifier:     v,
		MaxFileBytes: DefaultMaxFileBytes,
		SkipPaths:    DefaultSkipGlobs,
	}
}

func (s *Scanner) Name() string { return "secrets" }

// limits resolves the size limit and skip globs for one push: the policy's
// values where set, the scanner's own otherwise.
func (s *Scanner) limits(t *scanner.Target) (int64, []string) {
	max, globs := s.MaxFileBytes, s.SkipPaths
	if o := t.Secrets; o != nil {
		if o.MaxFileBytes > 0 {
			max = o.MaxFileBytes
		}
		if o.SkipGlobs != nil {
			globs = o.SkipGlobs
		}
	}
	return max, globs
}

// Scan reads each new file out of the quarantine repo and applies the rule
// set line by line, then does the same for each new commit's message.
func (s *Scanner) Scan(ctx context.Context, t *scanner.Target) ([]finding.Finding, error) {
	r := s.newRun()
	max, globs := s.limits(t)

	// Every blob the push introduces, so a secret added and later removed
	// within the push is still caught. Hand-built targets may only set Files.
	files := t.NewBlobs
	if files == nil {
		files = t.Files
	}

	for _, f := range files {
		if f.Blob == "" {
			continue // deleted
		}
		if err := ctx.Err(); err != nil {
			return s.abort(ctx, r), err
		}

		content, size, err := t.ReadFilePrefix(ctx, f, max)
		if err != nil {
			return s.abort(ctx, r), err
		}
		s.scanFile(ctx, r, f.Path, "", content, size, max, globs)
	}

	// A commit message is free text that the author controls and that
	// travels with the push, so it is as good a place to hide a pasted
	// token as any file. Findings are attributed to the commit. The author
	// and committer identities are free text too, and travel the same way.
	for _, c := range t.Commits {
		if err := ctx.Err(); err != nil {
			return s.abort(ctx, r), err
		}
		msg, size, author, committer, err := t.ReadCommit(ctx, c.Hash, max)
		if err != nil {
			return s.abort(ctx, r), err
		}
		s.scanText(ctx, r, "commit:"+c.Hash, c.Hash, msg, size, max)
		s.scanMeta(ctx, r, "author:"+c.Hash, c.Hash, "in commit author", author)
		s.scanMeta(ctx, r, "committer:"+c.Hash, c.Hash, "in commit committer", committer)
	}

	// Annotated tags carry a tagger identity and a message of their own.
	for _, tg := range t.Tags {
		s.scanMeta(ctx, r, "tagger:"+tg.Hash, tg.Hash, "in tagger", tg.Tagger)
		msg := tg.Message
		if max > 0 && int64(len(msg)) > max {
			msg = msg[:max]
		}
		s.scanMeta(ctx, r, "tag:"+tg.Hash, tg.Hash, "in tag message", msg)
	}

	// The ref name is chosen by the pusher and recorded everywhere the push
	// is, and a pushed ref is created upstream under that name. It is
	// attributed by its masked form so the finding itself never carries
	// the raw value.
	//
	// A deletion (NewRev all zeros) is not scanned: it sends nothing new
	// upstream, since the name is already there, and holding or blocking it
	// would stop people cleaning up a leaked branch through the gateway.
	// The name is still masked wherever it is recorded or shown.
	if t.Ref != "" && t.NewRev != gitutil.ZeroOID {
		s.scanMeta(ctx, r, "ref:"+Mask(t.Ref), "", "in ref name", t.Ref)
	}
	// One verification pass for the whole push, after every finding is in.
	r.finish(ctx, r.rules, s.Verifier)
	return r.out, nil
}

// scanMeta scans a short piece of push metadata (a ref name, an identity, a
// tag message) as text. what says where the match was, for the message; the
// file is the attribution and must not carry the raw value.
func (s *Scanner) scanMeta(ctx context.Context, r *run, file, commit, what, text string) {
	if text == "" {
		return
	}
	m := &matcher{s: s, ctx: ctx, r: r, blob: r.newBlob(), file: file, commit: commit, where: what}
	m.scan([]byte(text))
}

// abort ends a scan that failed part way: the findings so far are returned
// without a verification pass, so each secrets finding is Unknown/error
// rather than claiming verification was off.
func (s *Scanner) abort(ctx context.Context, r *run) []finding.Finding {
	r.markAll(VerifyError)
	return r.out
}

// ScanContent applies the rule set to one file's contents, with the
// scanner's own limits.
//
// It is exported so the red-team corpus can measure detection directly,
// without standing up a git repository for each of its cases.
func (s *Scanner) ScanContent(ctx context.Context, filePath string, content []byte) []finding.Finding {
	size := int64(len(content))
	if s.MaxFileBytes > 0 && size > s.MaxFileBytes {
		content = content[:s.MaxFileBytes]
	}
	return s.scanOne(ctx, filePath, content, size)
}

// ScanFile is ScanContent for a caller that read only a prefix of the file:
// content is what was read and size the file's true length, so the cut is
// reported as a skip. The local `scan` command uses it.
func (s *Scanner) ScanFile(ctx context.Context, filePath string, content []byte, size int64) []finding.Finding {
	return s.scanOne(ctx, filePath, content, size)
}

// scanOne scans one file for ScanContent and ScanFile. These entry points
// never verify: the red-team corpus, the review-note check and the local
// scan command must not send what they match to a third party, so the
// verification pass runs with no verifier whatever Scanner.Verifier is.
func (s *Scanner) scanOne(ctx context.Context, filePath string, content []byte, size int64) []finding.Finding {
	r := s.newRun()
	s.scanFile(ctx, r, filePath, "", content, size, s.MaxFileBytes, s.SkipPaths)
	r.finish(ctx, r.rules, nil)
	return r.out
}

// scanFile decides what a file gets: content is the (possibly cut) prefix
// and size the file's true length.
//
// The one rule is that nothing is dropped without a finding saying so.
// Binary content is not scanned, because a pattern scan of compressed bytes
// is noise, but it is reported -- and the name on the skip list only
// changes the reason given, never whether text is scanned.
func (s *Scanner) scanFile(ctx context.Context, r *run, filePath, commit string, content []byte, size, max int64, globs []string) {
	if isBinary(content) {
		reason := ReasonBinary
		if matchesGlob(globs, filePath) {
			reason = ReasonExtension
		}
		r.out = append(r.out, skipped(filePath, commit, reason, size, max))
		return
	}
	s.scanText(ctx, r, filePath, commit, content, size, max)
}

// scanText scans text and, when it was cut at max, reports the cut.
func (s *Scanner) scanText(ctx context.Context, r *run, filePath, commit string, content []byte, size, max int64) {
	if size > int64(len(content)) {
		r.out = append(r.out, skipped(filePath, commit, ReasonTooLarge, size, max))
	}
	s.matchLines(ctx, r, filePath, commit, content)
}

// skipped builds the finding that makes a skip visible. Low severity keeps
// ordinary binaries (images, fonts) from blocking by default; a policy can
// escalate it with secrets.on_skip or a rule on rule_id secrets.skipped.
func skipped(filePath, commit, reason string, size, max int64) finding.Finding {
	msg := ""
	switch reason {
	case ReasonBinary:
		msg = "binary content (NUL byte in the first 8000 bytes) was not scanned for secrets"
	case ReasonExtension:
		msg = "binary content in a file on the skip list was not scanned for secrets"
	case ReasonTooLarge:
		msg = fmt.Sprintf("%d bytes exceeds the %d byte limit; only the first %d bytes were scanned for secrets", size, max, max)
	}
	return finding.Finding{
		RuleID:   finding.RuleSecretsSkipped,
		Severity: finding.SeverityLow,
		Message:  msg,
		Commit:   commit,
		File:     filePath,
		Metadata: map[string]string{
			"reason": reason,
			"size":   strconv.FormatInt(size, 10),
		},
	}
}

// matchLines applies the rules to every line of text, and to base64 blobs
// found within a line.
func (s *Scanner) matchLines(ctx context.Context, r *run, filePath, commit string, content []byte) {
	m := &matcher{s: s, ctx: ctx, r: r, blob: r.newBlob(), file: filePath, commit: commit}
	m.scan(content)
}

// scan applies the rules to every line of content.
func (m *matcher) scan(content []byte) {
	sc := bufio.NewScanner(bytes.NewReader(content))
	// A line can be as long as the file. The default 1MiB cap would end
	// the scan silently at the first longer line -- the same hiding place
	// as the size limit -- so the cap is the content itself.
	sc.Buffer(make([]byte, 0, 64*1024), len(content)+1)

	for lineNo := 1; sc.Scan(); lineNo++ {
		line := sc.Text()
		m.line(line, lineNo, "")
		m.encoded(line, lineNo)
	}
}

// matcher carries the per-file state of a scan: the output and the buffers
// reused across lines.
type matcher struct {
	s      *Scanner
	ctx    context.Context
	file   string
	commit string
	// where, when set, replaces "committed" in a finding's message, for
	// matches in push metadata rather than in committed content.
	where string
	// r collects findings and the in-memory side table of raw matches; blob
	// identifies this file, message or metadata value within it.
	r    *run
	blob int

	// lower is reused across lines so the prefilter allocates nothing.
	// Most lines of most files match no rule, and the prefilter (one
	// Aho-Corasick pass over lower, see prefilter.go) is what keeps the
	// common case from paying for ten regex passes.
	lower []byte
	// buf is the prefilter's reused scratch slice.
	buf []int
	// src and decoded are the reused base64 input and output buffers.
	src, decoded []byte
}

// line applies every rule to one line. encoding is "" for text as written
// and names the transform when the line came out of a decoder.
func (m *matcher) line(line string, lineNo int, encoding string) {
	m.lower = appendLower(m.lower[:0], line)

	rules, cand := m.r.rules, m.r.cand
	if m.r.pf != nil {
		m.buf = m.r.pf.candidates(m.lower, cand, m.buf)
	} else {
		// No prefilter could be built for this rule set: run every rule.
		for i := range cand {
			cand[i] = true
		}
	}

	for i, rule := range rules {
		if !cand[i] {
			continue
		}
		secret, ok := rule.find(line)
		if !ok {
			continue
		}

		sev := finding.SeverityMedium
		meta := map[string]string{"rule": rule.Description, "layer": "pattern"}
		msg := rule.Description + " committed"
		if m.where != "" {
			msg = rule.Description + " " + m.where
		}
		if encoding != "" {
			meta["encoding"] = encoding
			msg += " (" + encoding + "-encoded)"
		}

		// Severity is the same with verification on or off; verification
		// only raises a verified credential afterwards (see run.finish).
		if IsHighEntropy(secret) {
			sev = finding.SeverityHigh
			meta["layer"] = "pattern+entropy"
		}
		// A rule with a fixed severity overrides the default; meta["layer"]
		// still reports what the entropy layer found.
		if rule.Severity > finding.SeverityInfo {
			sev = rule.Severity
		}

		if m.where != "" {
			lineNo = 0 // metadata is not a file: there is no line to point at
		}
		// The raw secret goes to the side table only, never into the finding.
		m.r.hits = append(m.r.hits, hit{fi: len(m.r.out), rule: rule.ID, secret: secret, blob: m.blob, line: lineNo})
		m.r.out = append(m.r.out, finding.Finding{
			RuleID:   rule.ID,
			Severity: sev,
			Message:  msg,
			Commit:   m.commit,
			File:     m.file,
			Line:     lineNo,
			Redacted: Redact(secret),
			Metadata: meta,
		})
	}
}

// appendLower appends the ASCII-lowercased form of s to dst.
//
// Only ASCII is folded, which is all the prefilter literals contain;
// strings.ToLower would allocate on every line and also fold runes the
// prefilter never asks about.
func appendLower(dst []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst = append(dst, c)
	}
	return dst
}

// SkipPath reports whether a path's name is on the skip list. Being on the
// list no longer keeps a file from being scanned; it only explains why a
// binary file was not (ReasonExtension).
func (s *Scanner) SkipPath(p string) bool { return matchesGlob(s.SkipPaths, p) }

// matchesGlob matches basename globs against the base of a path.
func matchesGlob(globs []string, p string) bool {
	base := path.Base(p)
	for _, pattern := range globs {
		if ok, _ := path.Match(pattern, base); ok {
			return true
		}
	}
	return false
}

// Redact masks a secret so it can be shown in a terminal, a SARIF report and
// the audit log without being leaked a second time by the tool reporting it.
func Redact(secret string) string {
	const keep = 4
	if len(secret) <= keep*2 {
		return strings.Repeat("*", len(secret))
	}
	return secret[:keep] + strings.Repeat("*", len(secret)-keep*2) + secret[len(secret)-keep:]
}

// isBinary uses git's own heuristic: a NUL byte in the first 8000 bytes.
func isBinary(b []byte) bool {
	if len(b) > 8000 {
		b = b[:8000]
	}
	return bytes.IndexByte(b, 0) >= 0
}
