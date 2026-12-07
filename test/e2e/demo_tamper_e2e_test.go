package e2e

// The audit chain tamper page (GET /demo/audit, POST /demo/audit/tamper) on the
// real binary: `gateway serve` in demo mode with the SHIPPED demo policy, behind
// the TLS proxy, with a log that holds real entries (releases, forwards, a
// block, two holds, an approval and a rejection, all with visitor hashes, refs
// and push ids).
//
// What these tests hold the page to:
//
//   - The real log is never written. Before every tamper request, and after it,
//     the real audit file's sha256, size, mtime and inode are compared with a
//     baseline, together with the entry count `gateway audit -verify` reports.
//     No push runs while the baseline holds, so any difference is the page's
//     doing.
//   - An unmodified copy verifies (the banner is green, a no-op edit round-trips).
//   - An edit of entry k, in each editable field, is reported at block k and
//     nowhere else, with the stored hash and the recomputed hash. The expected
//     recomputed hash is computed here, independently of the page: SHA-256 of
//     json.Marshal(audit.Entry) with the edit applied and Hash blank.
//   - The smarter attacker, who recomputes every later hash, produces a copy that
//     verifies on its own and is caught only by the anchor the gateway really
//     published (read from the process's own sink). Where no anchor can catch
//     it, the page says so plainly: a rewrite after the newest anchor, a log
//     reset since the last anchor, anchoring turned off.
//   - Fields other than verdict, repo and timestamp, and malformed values, are
//     refused with 400. The per-visitor limit answers 429 with Retry-After.
//   - Nothing private reaches a response: no visitor hash, ref, push id, repo
//     value, note or corpus secret, in the page or in any result.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
)

// ---- the real log, observed from outside ----------------------------------------

// tamperLogState is what is recorded of the real audit file. Verified is the
// entry count `gateway audit -verify` prints.
type tamperLogState struct {
	Sum      string
	Size     int64
	MTime    int64
	Inode    uint64
	Verified int
}

var verifiedRe = regexp.MustCompile(`audit log intact: (\d+) entries verified`)

func tamperLogSnapshot(t *testing.T, f *ServeFixture) tamperLogState {
	t.Helper()
	path := f.AuditPath()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("no inode on this platform")
	}
	m := verifiedRe.FindStringSubmatch(f.cli(t, "audit", "-verify"))
	if m == nil {
		t.Fatal("gateway audit -verify did not print the entry count")
	}
	n, _ := strconv.Atoi(m[1])
	return tamperLogState{Sum: hex.EncodeToString(sum[:]), Size: fi.Size(), MTime: fi.ModTime().UnixNano(), Inode: st.Ino, Verified: n}
}

func tamperEntries(t *testing.T, f *ServeFixture) []audit.Entry {
	t.Helper()
	var out []audit.Entry
	for _, line := range strings.Split(strings.TrimSpace(readFile(t, f.AuditPath())), "\n") {
		var e audit.Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("audit line: %v", err)
		}
		out = append(out, e)
	}
	return out
}

// tamperPrivateWords are the values of the real log that no response may carry:
// visitor hashes (whole and bare), push ids, refs and branch names, revisions,
// repo names and longer reasons.
func tamperPrivateWords(entries []audit.Entry) []string {
	set := map[string]bool{}
	add := func(s string) {
		if len(s) >= 8 && strings.Trim(s, "0") != "" {
			set[s] = true
		}
	}
	for _, e := range entries {
		add(e.Actor)
		add(strings.TrimPrefix(e.Actor, "demo-visitor:"))
		add(e.PushID)
		add(e.Ref)
		add(strings.TrimPrefix(e.Ref, "refs/heads/"))
		add(e.OldRev)
		add(e.NewRev)
		add(e.Repo)
		for _, r := range e.Reasons {
			add(r)
		}
	}
	var out []string
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// ---- hashes, computed here and not by the page --------------------------------------

func tamperHash(e audit.Entry) string {
	e.Hash = ""
	b, err := json.Marshal(e)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func tamperApply(e *audit.Entry, field, value string) {
	switch field {
	case "verdict":
		e.Verdict = value
	case "repo":
		e.Repo = value
	case "timestamp":
		ts, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			panic(err)
		}
		e.Time = ts
	}
}

// expectEdit is the recomputed hash of entry k with the edit and nothing else.
func expectEdit(entries []audit.Entry, k int, field, value string) string {
	e := entries[k-1]
	tamperApply(&e, field, value)
	return tamperHash(e)
}

// expectRechain is the hash entry `at` gets when entries k.. are all re-sealed
// after the edit of k.
func expectRechain(entries []audit.Entry, k int, field, value string, at int) string {
	prev := entries[k-1].PrevHash
	for i := k; i <= at; i++ {
		e := entries[i-1]
		if i == k {
			tamperApply(&e, field, value)
		}
		e.PrevHash = prev
		prev = tamperHash(e)
	}
	return prev
}

// ---- reading the page ---------------------------------------------------------------

type tamperBlock struct {
	Seq     int
	Classes string
	HTML    string
}

func (b tamperBlock) has(class string) bool {
	for _, c := range strings.Fields(b.Classes) {
		if c == class {
			return true
		}
	}
	return false
}

var tamperBlockRe = regexp.MustCompile(`(?s)<li class="block([^"]*)" id="entry-(\d+)">(.*?)</li>`)

func tamperBlocks(body string) []tamperBlock {
	var out []tamperBlock
	for _, m := range tamperBlockRe.FindAllStringSubmatch(body, -1) {
		n, _ := strconv.Atoi(m[2])
		out = append(out, tamperBlock{Seq: n, Classes: m[1], HTML: m[3]})
	}
	return out
}

func classSeqs(bs []tamperBlock, class string) []int {
	var out []int
	for _, b := range bs {
		if b.has(class) {
			out = append(out, b.Seq)
		}
	}
	return out
}

func blockOf(t *testing.T, bs []tamperBlock, seq int) tamperBlock {
	t.Helper()
	for _, b := range bs {
		if b.Seq == seq {
			return b
		}
	}
	t.Fatalf("no block for entry %d on the page", seq)
	return tamperBlock{}
}

var resultRe = regexp.MustCompile(`(?s)<p class="result" role="alert">(.*?)</p>`)

// resultText is the text of the one-paragraph summary (p.result[role=alert]).
func resultText(t *testing.T, body string) string {
	t.Helper()
	m := resultRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no p.result[role=alert] on the page:\n%s", body)
	}
	return html.UnescapeString(m[1])
}

var (
	bannerRe     = regexp.MustCompile(`(?s)<p class="chain-status ([a-z-]+)" role="status">(.*?)</p>`)
	anchorLineRe = regexp.MustCompile(`(?s)<p class="anchor-line[^"]*">(.*?)</p>`)
)

func pluralEntriesText(n int) string {
	if n == 1 {
		return "1 entry"
	}
	return fmt.Sprintf("%d entries", n)
}

// ---- the environment of one test -----------------------------------------------------

type tamperEnv struct {
	t     *testing.T
	f     *ServeFixture
	fb    forbidden
	words []string
	base  tamperLogState
	// responses is how many response bodies were checked for leaks.
	responses int
}

func newTamperEnv(t *testing.T, f *ServeFixture, specs []secretSpec) *tamperEnv {
	t.Helper()
	return &tamperEnv{t: t, f: f, fb: forbidden{specs: specs}}
}

// learn adds the private values of the current log to the forbidden words and
// records the real log's state as the baseline every tamper request must keep.
func (e *tamperEnv) learn() []audit.Entry {
	e.t.Helper()
	entries := tamperEntries(e.t, e.f)
	seen := map[string]bool{}
	for _, w := range e.words {
		seen[w] = true
	}
	for _, w := range tamperPrivateWords(entries) {
		if !seen[w] {
			e.words = append(e.words, w)
		}
	}
	e.base = tamperLogSnapshot(e.t, e.f)
	if e.base.Verified != len(entries) {
		e.t.Fatalf("gateway audit -verify counts %d entries, the file has %d", e.base.Verified, len(entries))
	}
	return entries
}

// leaks checks one response body for every private value.
func (e *tamperEnv) leaks(where, body string) {
	e.t.Helper()
	e.responses++
	assertNoForbidden(e.t, e.fb, where, body)
	for _, w := range e.words {
		if strings.Contains(body, w) {
			e.t.Errorf("LEAK: %s contains the private value %q", where, w)
		}
	}
}

// same fails the test if the real log is not what the baseline says.
func (e *tamperEnv) same(where string) {
	e.t.Helper()
	if got := tamperLogSnapshot(e.t, e.f); got != e.base {
		e.t.Fatalf("the real audit log changed %s:\n before %+v\n after  %+v", where, e.base, got)
	}
}

// page is GET /demo/audit as v: 200, strict CSP, nothing private.
func (e *tamperEnv) page(v *visitor, where string) string {
	e.t.Helper()
	r := v.get("/demo/audit")
	if r.Status != http.StatusOK {
		e.t.Fatalf("GET /demo/audit (%s) = %d\n%s", where, r.Status, r.Body)
	}
	e.cspOK(where, r)
	e.leaks("GET /demo/audit ("+where+")", r.Body)
	return r.Body
}

func (e *tamperEnv) cspOK(where string, r pageResp) {
	e.t.Helper()
	csp := r.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "script-src") {
		e.t.Errorf("%s: Content-Security-Policy = %q, want the strict default without script-src", where, csp)
	}
	if strings.Contains(r.Body, "<script") {
		e.t.Errorf("%s: the page carries a <script", where)
	}
}

func tamperForm(seq int, field, value, mode string) url.Values {
	return url.Values{"seq": {strconv.Itoa(seq)}, "field": {field}, "new_value": {value}, "mode": {mode}}
}

// post loads the page as v (for the CSRF pair), posts the form from this site's
// origin, and checks the real log before and after.
func (e *tamperEnv) post(v *visitor, form url.Values) pageResp {
	e.t.Helper()
	desc := fmt.Sprintf("seq=%s field=%s mode=%s", form.Get("seq"), form.Get("field"), form.Get("mode"))
	e.same("before the request (" + desc + ")")
	body := e.page(v, "before "+desc)
	form.Set("csrf", csrfOf(e.t, body))
	r := v.do("POST", "/demo/audit/tamper", form, map[string]string{"Origin": e.f.Proxy.URL})
	e.leaks("POST /demo/audit/tamper ("+desc+")", r.Body)
	if r.Header.Get("Content-Security-Policy") == "" {
		e.t.Errorf("the response to %s has no CSP header", desc)
	}
	e.same("after the request (" + desc + ")")
	return r
}

// ok posts and requires 200.
func (e *tamperEnv) ok(form url.Values) pageResp {
	e.t.Helper()
	r := e.post(e.f.Proxy.newVisitor(e.t), form)
	if r.Status != http.StatusOK {
		e.t.Fatalf("tamper %v = %d, want 200\n%s", form, r.Status, r.Body)
	}
	return r
}

// ---- the log the tests tamper with --------------------------------------------------

type tamperSeed struct {
	Specs []secretSpec
	Notes []string
}

// seedTamperLog fills the demo log through the public front door: two clean
// pushes (released and forwarded), one push the shipped policy blocks, and two
// it holds, of which one is approved and one rejected on the public page. It
// returns when the approved branch has reached the upstream, so the forwards
// are in the log.
func seedTamperLog(t *testing.T, f *ServeFixture) tamperSeed {
	t.Helper()
	cAWSKey := corpusCase(t, "aws-key-in-dotenv")
	cGH := corpusCase(t, "github-token-ghp")
	cBlock := corpusCase(t, "aws-secret-in-dotenv")
	seed := tamperSeed{Specs: []secretSpec{newSecretSpec(t, cAWSKey), newSecretSpec(t, cGH), newSecretSpec(t, cBlock)}}
	for _, s := range seed.Specs {
		f.Plant(s.Raw)
	}
	keeper := f.Proxy.newVisitor(t)
	push := func(name, branch, msg string, files map[string]string) (head string, out string, err error) {
		w := demoWork(t, f, name, "Pat Visitor", "pat@example.com", msg, files)
		head = strings.TrimSpace(run(t, w, "git", "rev-parse", "HEAD"))
		out, err = proxyPush(f, f.Proxy.newVisitor(t), w, branch)
		return
	}
	for i, name := range []string{"one", "two"} {
		head, out, err := push("clean-"+name, "try/clean-"+name, "clean push "+name, map[string]string{name + ".txt": "hello " + name + "\n"})
		if err != nil {
			t.Fatalf("clean push %d: %v\n%s", i, err, out)
		}
		f.WaitUpstreamRev(t, "refs/heads/try/clean-"+name, head, 20*time.Second)
	}
	if _, out, err := push("blocked", "try/blocked-env", "add production env", map[string]string{cBlock.Path: cBlock.Content}); err == nil ||
		!strings.Contains(strings.ToLower(out), "block") {
		t.Fatalf("the AWS secret key push was not blocked (err %v):\n%s", err, scrubForbidden(out, []string{cBlock.Secret}))
	}
	holds := map[string]string{}
	var approvedHead string
	type heldCase struct {
		name, branch, path, content string
	}
	for _, c := range []heldCase{
		{"held-key", "try/held-key", cAWSKey.Path, cAWSKey.Content},
		{"held-gh", "try/held-gh", cGH.Path, cGH.Content},
	} {
		before := holdIDs(keeper.get200("/demo/holds"))
		head, out, err := push(c.name, c.branch, "add "+c.name, map[string]string{c.path: c.content})
		if err == nil {
			t.Fatalf("push %s was not held:\n%s", c.branch, scrubForbidden(out, nil))
		}
		holds[c.branch] = newHoldID(t, keeper.get200("/demo/holds"), before)
		if c.branch == "try/held-key" {
			approvedHead = head
		}
	}
	decide := func(id, which, note string) {
		page := keeper.get200("/demo/holds/" + id)
		r := keeper.do("POST", "/demo/holds/"+id+"/"+which,
			url.Values{"csrf": {csrfOf(t, page)}, "note": {note}}, map[string]string{"Origin": f.Proxy.URL})
		if r.Status != http.StatusSeeOther {
			t.Fatalf("%s = %d\n%s\n%s", which, r.Status, r.Body, f.Logs())
		}
		seed.Notes = append(seed.Notes, note)
	}
	decide(holds["try/held-key"], "approve", "reviewed: documented example value, safe to release")
	decide(holds["try/held-gh"], "reject", "rejected: looks like a real credential")
	f.WaitUpstreamRev(t, "refs/heads/try/held-key", approvedHead, 20*time.Second)
	return seed
}

// waitAnchoredHead waits until the page says the real chain verifies with the
// current number of entries AND matches an anchor published for the newest
// entry, and the log then stays still for longer than the anchor interval. It
// returns the entry count and the anchor line.
func waitAnchoredHead(t *testing.T, f *ServeFixture, v *visitor) (int, string) {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for {
		n := len(tamperEntries(t, f))
		page := html.UnescapeString(v.get200("/demo/audit"))
		anchored := fmt.Sprintf("(entry %d); entries after %d are not covered yet.", n, n)
		if strings.Contains(page, "Chain verifies: "+pluralEntriesText(n)+" since the last demo reset.") && strings.Contains(page, anchored) {
			time.Sleep(1500 * time.Millisecond)
			if len(tamperEntries(t, f)) == n {
				m := anchorLineRe.FindStringSubmatch(page)
				if m == nil {
					t.Fatal("no anchor line on the page")
				}
				return n, m[1]
			}
			continue
		}
		if time.Now().After(deadline) {
			t.Fatalf("after 45s the page never showed a chain of %d entries matching an anchor for entry %d:\n%s\n%s", n, n, page, f.Logs())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// waitChain waits until the page shows a verifying chain of n entries and the
// log holds exactly n entries, steady for a moment.
func waitChain(t *testing.T, f *ServeFixture, v *visitor, n int) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		page := html.UnescapeString(v.get200("/demo/audit"))
		if len(tamperEntries(t, f)) == n && strings.Contains(page, "Chain verifies: "+pluralEntriesText(n)+" since the last demo reset.") {
			time.Sleep(700 * time.Millisecond)
			if len(tamperEntries(t, f)) == n {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("after 30s the page never showed a verifying chain of %d entries:\n%s", n, page)
		}
		time.Sleep(150 * time.Millisecond)
	}
}

// ---- assertions on result pages -------------------------------------------------------

// wantEditCaught checks an edit-mode result for entry k.
func wantEditCaught(t *testing.T, r pageResp, entries []audit.Entry, k int, field, value string) {
	t.Helper()
	if r.Status != http.StatusOK {
		t.Fatalf("edit k=%d %s = %d\n%s", k, field, r.Status, r.Body)
	}
	stored := entries[k-1].Hash
	recomputed := expectEdit(entries, k, field, value)
	if stored == recomputed {
		t.Fatalf("the test's own edit of entry %d (%s) did not change the hash", k, field)
	}
	sentence := fmt.Sprintf("Entry %d's contents no longer match its stored hash: stored %s, recomputed %s.", k, stored, recomputed)
	got := resultText(t, r.Body)
	if !strings.Contains(got, sentence) {
		t.Errorf("edit k=%d %s: result is %q, want it to contain %q", k, field, got, sentence)
	}
	if field == "repo" && !strings.HasPrefix(got, fmt.Sprintf("You changed the repo field of entry %d. ", k)) {
		t.Errorf("edit k=%d repo: result does not start with the repo notice: %q", k, got)
	}
	bs := tamperBlocks(r.Body)
	if len(bs) != len(entries) {
		t.Errorf("edit k=%d %s: %d blocks on the page, want %d", k, field, len(bs), len(entries))
	}
	if broken := classSeqs(bs, "link-broken"); len(broken) != 1 || broken[0] != k {
		t.Errorf("edit k=%d %s: broken blocks %v, want exactly [%d]", k, field, broken, k)
	}
	if unc := classSeqs(bs, "link-uncaught"); len(unc) != 0 {
		t.Errorf("edit k=%d %s: uncaught blocks %v, want none", k, field, unc)
	}
	bk := blockOf(t, bs, k)
	if !strings.Contains(bk.HTML, "<strong>broken</strong>") || !strings.Contains(html.UnescapeString(bk.HTML), sentence) {
		t.Errorf("edit k=%d %s: block %d does not say broken with the sentence:\n%s", k, field, k, bk.HTML)
	}
	switch field {
	case "verdict":
		if !strings.Contains(bk.HTML, `<span class="verdict">`+value+`</span>`) {
			t.Errorf("edit k=%d verdict: block does not show the new verdict %q:\n%s", k, value, bk.HTML)
		}
	case "timestamp":
		ts, _ := time.Parse(time.RFC3339Nano, value)
		if want := ts.UTC().Format("2006-01-02 15:04:05 UTC"); !strings.Contains(bk.HTML, want) {
			t.Errorf("edit k=%d timestamp: block does not show %q:\n%s", k, want, bk.HTML)
		}
	}
	if !strings.Contains(r.Body, "The real audit log was not touched") {
		t.Errorf("edit k=%d %s: the page does not say the real log was not touched", k, field)
	}
}

var publishedAtRe = regexp.MustCompile(`published at ([0-9-]+ [0-9:]+ UTC): published ([0-9a-f]{64}), now ([0-9a-f]{64})\.`)

// ---- the tests ---------------------------------------------------------------------------

func TestDemoTamperAnchoredEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the real binary and pushes through it")
	}
	started := time.Now()
	f := newDemoServeFixtureWith(t, demoServeOptions{
		ShippedPolicy: true, TLSProxy: true,
		TopExtra:  "audit:\n  anchor_interval: 1s\n",
		DemoExtra: "  caps:\n    tamper_per_ip_per_minute: 5\n",
	})
	seed := seedTamperLog(t, f)
	env := newTamperEnv(t, f, seed.Specs)

	// A real anchor over the newest entry, published by the running gateway and
	// shown by the page: this is the RecordingSink wiring, end to end.
	reader := f.Proxy.newVisitor(t)
	n, anchorLine := waitAnchoredHead(t, f, reader)
	entries := env.learn()
	if len(entries) != n {
		t.Fatalf("the log has %d entries, the page %d", len(entries), n)
	}
	if n < 8 || n > 30 {
		t.Fatalf("expected between 8 and 30 entries (all inside the window), got %d", n)
	}
	verdicts := map[string]int{}
	actors := map[string]bool{}
	for _, e := range entries {
		verdicts[e.Verdict]++
		if e.Actor != "" {
			actors[e.Actor] = true
		}
		if e.Repo == "" && e.Verdict != "demo-reset" {
			t.Errorf("entry %d has no repo", e.Time.UnixNano())
		}
	}
	for _, v := range []string{"release", "block", "hold", "approved", "rejected", "forwarded"} {
		if verdicts[v] == 0 {
			t.Errorf("the log has no %q entry: %v", v, verdicts)
		}
	}
	if len(actors) == 0 || len(env.words) < 10 {
		t.Fatalf("the privacy check would be thin: %d actors, %d private words", len(actors), len(env.words))
	}
	headHash := entries[n-1].Hash
	if !strings.Contains(grepLines(f.Logs(), "audit anchor"), headHash) {
		t.Errorf("serve never logged an anchor for the head hash %s:\n%s", headHash, grepLines(f.Logs(), "audit anchor"))
	}
	t.Logf("log: %d entries %v; %d private words watched; baseline %+v", n, verdicts, len(env.words), env.base)

	// --- the page for the unmodified log ---------------------------------------------
	t.Run("unmodified_copy_verifies", func(t *testing.T) {
		page := env.page(reader, "baseline")
		m := bannerRe.FindStringSubmatch(page)
		if m == nil || m[1] != "chain-ok" || html.UnescapeString(m[2]) != fmt.Sprintf("Chain verifies: %s since the last demo reset.", pluralEntriesText(n)) {
			t.Errorf("banner = %q, want the green chain-ok banner for %d entries", m, n)
		}
		if strings.Contains(page, "chain-bad") || strings.Contains(page, "link-broken") || strings.Contains(page, "link-uncaught") {
			t.Error("the page of the intact log shows a red or amber state")
		}
		bs := tamperBlocks(page)
		if len(bs) != n {
			t.Fatalf("%d blocks, want %d", len(bs), n)
		}
		if anch := classSeqs(bs, "anchored"); len(anch) != 1 || anch[0] != n {
			t.Errorf("anchored blocks %v, want [%d]", anch, n)
		}
		if !strings.Contains(blockOf(t, bs, n).HTML, "anchored") {
			t.Error("the anchored block does not say so in text")
		}
		if !strings.HasPrefix(anchorLine, "Matches the anchor published at ") {
			t.Errorf("anchor line = %q", anchorLine)
		}
		env.same("after the page loads")
		// A round trip of an untouched value is byte for byte the same copy:
		// nothing changed, and the page says so, in both modes.
		for _, mode := range []string{"edit", "recompute"} {
			for k, e := range map[int]audit.Entry{1: entries[0], n: entries[n-1]} {
				for field, value := range map[string]string{"verdict": e.Verdict, "timestamp": e.Time.Format(time.RFC3339Nano)} {
					r := env.ok(tamperForm(k, field, value, mode))
					if got := resultText(t, r.Body); got != "That value is already stored, so nothing changed and the chain still verifies." {
						t.Errorf("%s k=%d %s with the stored value: %q", mode, k, field, got)
					}
					if len(classSeqs(tamperBlocks(r.Body), "link-broken")) != 0 {
						t.Errorf("%s k=%d %s with the stored value: a block is broken", mode, k, field)
					}
				}
			}
		}
	})

	// --- edit mode: caught at the right link ------------------------------------------
	t.Run("edit_is_caught_at_the_right_link", func(t *testing.T) {
		values := []struct{ field, value string }{
			{"verdict", "forged-ok"},
			{"repo", "evil/forged-repo"},
			{"timestamp", "2031-05-06T07:08:09+02:00"},
		}
		ks := []int{1, 2, n / 2, n - 1, n}
		for _, v := range values {
			for _, k := range ks {
				r := env.ok(tamperForm(k, v.field, v.value, "edit"))
				wantEditCaught(t, r, entries, k, v.field, v.value)
			}
		}
	})

	// --- recompute mode: the anchor catches it ------------------------------------------
	t.Run("recompute_is_caught_by_the_anchor", func(t *testing.T) {
		anchorTime := regexp.MustCompile(`published at ([0-9-]+ [0-9:]+ UTC)`).FindStringSubmatch(anchorLine)
		if anchorTime == nil {
			t.Fatalf("no time in the anchor line %q", anchorLine)
		}
		values := []struct {
			field, value string
			k            int
		}{
			{"verdict", "forged-ok", 1},
			{"verdict", "forged-ok", 2},
			{"verdict", "forged-ok", n / 2},
			{"verdict", "forged-ok", n},
			{"repo", "evil/forged-repo", n / 2},
			{"timestamp", "2031-05-06T07:08:09+02:00", n - 1},
		}
		for _, c := range values {
			r := env.ok(tamperForm(c.k, c.field, c.value, "recompute"))
			got := resultText(t, r.Body)
			label := fmt.Sprintf("recompute k=%d %s", c.k, c.field)
			if !strings.HasPrefix(got, "The rewritten copy verifies on its own: every later hash was recomputed.") {
				t.Errorf("%s: result does not say the copy verifies on its own: %q", label, got)
			}
			m := publishedAtRe.FindStringSubmatch(got)
			if m == nil {
				t.Errorf("%s: result does not say the entry no longer has the published hash: %q", label, got)
				continue
			}
			if !strings.Contains(got, fmt.Sprintf("But entry %d no longer has the hash the gateway published at", n)) {
				t.Errorf("%s: the result is not about entry %d: %q", label, n, got)
			}
			if m[1] != anchorTime[1] {
				t.Errorf("%s: published at %s, the page's anchor line says %s", label, m[1], anchorTime[1])
			}
			if m[2] != headHash {
				t.Errorf("%s: published hash %s is not the real entry %d's hash %s", label, m[2], n, headHash)
			}
			if want := expectRechain(entries, c.k, c.field, c.value, n); m[3] != want {
				t.Errorf("%s: now %s, independently computed %s", label, m[3], want)
			}
			if m[2] == m[3] {
				t.Errorf("%s: the two hashes are equal", label)
			}
			bs := tamperBlocks(r.Body)
			if broken := classSeqs(bs, "link-broken"); len(broken) != 1 || broken[0] != n {
				t.Errorf("%s: broken blocks %v, want exactly [%d]", label, broken, n)
			}
			if !strings.Contains(blockOf(t, bs, n).HTML, "<strong>broken</strong>") {
				t.Errorf("%s: block %d does not say broken", label, n)
			}
			if strings.Contains(r.Body, "chain-bad") || len(classSeqs(bs, "link-uncaught")) != 0 {
				t.Errorf("%s: the page shows another bad state", label)
			}
		}
	})

	// --- refused input -------------------------------------------------------------------
	t.Run("disallowed_fields_and_bad_values_are_400", func(t *testing.T) {
		valid := func() url.Values { return tamperForm(2, "verdict", "ok-now", "edit") }
		with := func(k, v string) url.Values { f := valid(); f.Set(k, v); return f }
		cases := []struct {
			name string
			form url.Values
		}{
			{"field actor", with("field", "actor")},
			{"field push_id", with("field", "push_id")},
			{"field hash", with("field", "hash")},
			{"field prev_hash", with("field", "prev_hash")},
			{"field reasons", with("field", "reasons")},
			{"field unknown", with("field", "no_such_field")},
			{"field empty", with("field", "")},
			{"verdict upper case", with("new_value", "NOT ALLOWED")},
			{"verdict too long", with("new_value", strings.Repeat("a", 33))},
			{"value empty", with("new_value", "")},
			{"value overlong", with("new_value", strings.Repeat("a", 65))},
			{"repo with a space", func() url.Values { f := with("field", "repo"); f.Set("new_value", "a b"); return f }()},
			{"timestamp not RFC 3339", func() url.Values { f := with("field", "timestamp"); f.Set("new_value", "yesterday"); return f }()},
			{"timestamp year 1999", func() url.Values {
				f := with("field", "timestamp")
				f.Set("new_value", "1999-01-02T03:04:05Z")
				return f
			}()},
			{"seq not a number", with("seq", "two")},
			{"seq zero", with("seq", "0")},
			{"seq beyond the log", with("seq", strconv.Itoa(n+1))},
			{"mode unknown", with("mode", "both")},
		}
		for _, c := range cases {
			r := env.post(f.Proxy.newVisitor(t), c.form)
			if r.Status != http.StatusBadRequest {
				t.Errorf("%s: status %d, want 400\n%s", c.name, r.Status, r.Body)
			}
			if strings.Contains(r.Body, `class="result"`) || len(tamperBlocks(r.Body)) != 0 {
				t.Errorf("%s: the refusal looks like a result page", c.name)
			}
		}
		// Forged posts are refused before anything else.
		v := f.Proxy.newVisitor(t)
		body := env.page(v, "forged")
		good := valid()
		good.Set("csrf", csrfOf(t, body))
		if r := v.do("POST", "/demo/audit/tamper", good, nil); r.Status != http.StatusForbidden {
			t.Errorf("no Origin: status %d, want 403", r.Status)
		}
		if r := v.do("POST", "/demo/audit/tamper", good, map[string]string{"Origin": "https://evil.example"}); r.Status != http.StatusForbidden {
			t.Errorf("foreign Origin: status %d, want 403", r.Status)
		}
		bad := valid()
		bad.Set("csrf", strings.Repeat("0", len(good.Get("csrf"))))
		if r := v.do("POST", "/demo/audit/tamper", bad, map[string]string{"Origin": f.Proxy.URL}); r.Status != http.StatusForbidden {
			t.Errorf("wrong CSRF: status %d, want 403", r.Status)
		}
		env.same("after the forged posts")
	})

	// --- the rate limit -----------------------------------------------------------------------
	t.Run("rate_limit", func(t *testing.T) {
		const limit = 5
		a, b := f.Proxy.newVisitor(t), f.Proxy.newVisitor(t)
		for i := 0; i < limit; i++ {
			if r := env.post(a, tamperForm(2, "verdict", "again-"+strconv.Itoa(i), "edit")); r.Status != http.StatusOK {
				t.Fatalf("request %d of %d = %d, want 200", i+1, limit, r.Status)
			}
		}
		r := env.post(a, tamperForm(2, "verdict", "one-too-many", "edit"))
		if r.Status != http.StatusTooManyRequests {
			t.Fatalf("request %d = %d, want 429\n%s", limit+1, r.Status, r.Body)
		}
		if ra, err := strconv.Atoi(r.Header.Get("Retry-After")); err != nil || ra < 1 || ra > 61 {
			t.Errorf("Retry-After = %q, want 1..61 seconds", r.Header.Get("Retry-After"))
		}
		if r := env.post(b, tamperForm(2, "verdict", "other-visitor", "edit")); r.Status != http.StatusOK {
			t.Errorf("a second visitor got %d, want 200 while the first is limited", r.Status)
		}
		// Reading the page is not limited.
		env.page(a, "while limited")
	})

	// --- the real log, once more --------------------------------------------------------------------
	env.same("at the end")
	if got := tamperLogSnapshot(t, f); got.Verified != env.base.Verified || got.Verified != n {
		t.Errorf("gateway audit -verify counts %d entries, want %d", got.Verified, n)
	}
	checkOutputs(t, f, forbidden{specs: seed.Specs}, false)
	if lines := grepLines(f.Logs(), "withheld"); lines != "" {
		t.Errorf("serve logs contain a \"withheld\" line:\n%s", lines)
	}
	t.Logf("%d response bodies checked for private values; whole test took %v", env.responses, time.Since(started).Round(time.Millisecond))
}

// The honest cases: the newest anchor does not reach the entry, an anchor from
// before a demo reset, and no anchor at all. The interval is an hour, so the
// only anchor is the startup one.
func TestDemoTamperNoAnchorCases(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the real binary and pushes through it")
	}
	started := time.Now()
	f := newDemoServeFixtureWith(t, demoServeOptions{
		ShippedPolicy: true, TLSProxy: true,
		TopExtra: "audit:\n  anchor_interval: 1h\n",
	})
	env := newTamperEnv(t, f, nil)
	reader := f.Proxy.newVisitor(t)

	// The startup anchor covers entry 1 and is shown for it.
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(html.UnescapeString(reader.get200("/demo/audit")), "(entry 1); entries after 1 are not covered yet.") {
		if time.Now().After(deadline) {
			t.Fatalf("the startup anchor never showed on the page\n%s", f.Logs())
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Two more entries (a release and its forward), after that anchor.
	head, out, err := func() (string, string, error) {
		w := demoWork(t, f, "pre", "Pat Visitor", "pat@example.com", "clean push pre", map[string]string{"pre.txt": "hello\n"})
		h := strings.TrimSpace(run(t, w, "git", "rev-parse", "HEAD"))
		o, e := proxyPush(f, f.Proxy.newVisitor(t), w, "try/pre")
		return h, o, e
	}()
	if err != nil {
		t.Fatalf("clean push: %v\n%s", err, out)
	}
	f.WaitUpstreamRev(t, "refs/heads/try/pre", head, 20*time.Second)
	waitChain(t, f, reader, 3)
	entries := env.learn()

	t.Run("a_rewrite_after_the_newest_anchor_is_not_caught", func(t *testing.T) {
		page := html.UnescapeString(env.page(reader, "before"))
		if !strings.Contains(page, "(entry 1); entries after 1 are not covered yet.") {
			t.Fatalf("the page does not show the startup anchor for entry 1:\n%s", page)
		}
		r := env.ok(tamperForm(2, "verdict", "forged-ok", "recompute"))
		got := resultText(t, r.Body)
		want := "No published anchor covers entry 2 yet (the newest covers entries up to 1); a rewrite made before the next anchor is not caught by anchoring."
		if !strings.Contains(got, want) || !strings.HasPrefix(got, "The rewritten copy verifies on its own") {
			t.Errorf("result = %q, want it to verify on its own and contain %q", got, want)
		}
		if strings.Contains(got, "no longer has the hash") {
			t.Errorf("the page claims the rewrite was caught: %q", got)
		}
		bs := tamperBlocks(r.Body)
		if unc := classSeqs(bs, "link-uncaught"); len(unc) != 1 || unc[0] != 2 {
			t.Errorf("uncaught blocks %v, want [2]", unc)
		}
		if b := blockOf(t, bs, 2); !strings.Contains(b.HTML, "<strong>not covered by an anchor</strong>") {
			t.Errorf("block 2 does not say it is not covered by an anchor:\n%s", b.HTML)
		}
		if broken := classSeqs(bs, "link-broken"); len(broken) != 0 {
			t.Errorf("broken blocks %v, want none: nothing caught this rewrite", broken)
		}
		// The same rewrite of entry 1, which the anchor does cover, IS caught.
		r = env.ok(tamperForm(1, "verdict", "forged-ok", "recompute"))
		m := publishedAtRe.FindStringSubmatch(resultText(t, r.Body))
		if m == nil || m[2] != entries[0].Hash || m[3] != expectRechain(entries, 1, "verdict", "forged-ok", 1) {
			t.Errorf("rewrite of entry 1: result %q, want the anchor to catch it with the real and the recomputed hash of entry 1", resultText(t, r.Body))
		}
		if broken := classSeqs(tamperBlocks(r.Body), "link-broken"); len(broken) != 1 || broken[0] != 1 {
			t.Errorf("rewrite of entry 1: broken blocks %v, want [1]", broken)
		}
		// An edit that is not re-chained is caught by the chain alone, anchor or not.
		wantEditCaught(t, env.ok(tamperForm(3, "verdict", "forged-ok", "edit")), entries, 3, "verdict", "forged-ok")
	})

	t.Run("after_a_reset_no_anchor_is_claimed", func(t *testing.T) {
		const noAnchor = "No anchor has been published since the last demo reset"
		oldAnchor := entries[0].Hash // the anchor the page showed before the reset was for this entry
		if out := f.cli(t, "demo", "reset"); !strings.Contains(out, "demo reset complete") {
			t.Fatalf("unexpected reset output:\n%s", out)
		}
		for deadline := time.Now().Add(10 * time.Second); !strings.Contains(f.Logs(), "demo reset observed"); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("serve never observed the reset:\n%s", f.Logs())
			}
		}
		// The reset replaced the real log; no tamper request has run since the
		// baseline was taken, and the log is exactly the reset entry.
		if got := f.auditVerdicts(t); strings.Join(got, ",") != "demo-reset" {
			t.Fatalf("audit after the reset = %v, want exactly [demo-reset]", got)
		}
		waitChain(t, f, reader, 1)
		env.learn()
		if post := tamperEntries(t, f)[0].Hash; post == oldAnchor {
			t.Fatal("the new entry 1 has the old entry 1's hash; the reset proves nothing")
		}

		check := func(where string, n int) {
			t.Helper()
			page := html.UnescapeString(env.page(reader, where))
			if !strings.Contains(page, noAnchor+". The gateway publishes one every 1h when the log has changed.") {
				t.Errorf("%s: the page does not say %q:\n%s", where, noAnchor, page)
			}
			if strings.Contains(page, "Matches the anchor") || strings.Contains(page, "no longer matches the anchor") || len(classSeqs(tamperBlocks(page), "anchored")) != 0 {
				t.Errorf("%s: the page claims an anchor although none was published since the reset", where)
			}
			for _, k := range []int{1, n} {
				r := env.ok(tamperForm(k, "verdict", "forged-ok", "recompute"))
				got := resultText(t, r.Body)
				label := fmt.Sprintf("%s: recompute k=%d", where, k)
				if !strings.Contains(got, noAnchor) || !strings.Contains(got, "so nothing here can catch this rewrite") ||
					!strings.HasPrefix(got, "The rewritten copy verifies on its own") {
					t.Errorf("%s: result = %q", label, got)
				}
				for _, claim := range []string{"no longer has the hash", "published at", "not covered by an anchor"} {
					if strings.Contains(got, claim) {
						t.Errorf("%s: the result claims %q although no anchor exists: %q", label, claim, got)
					}
				}
				bs := tamperBlocks(r.Body)
				if len(classSeqs(bs, "link-broken"))+len(classSeqs(bs, "link-uncaught")) != 0 {
					t.Errorf("%s: a block is marked, but nothing caught the rewrite", label)
				}
			}
		}
		check("right after the reset", 1)

		// More entries after the reset: the old anchor is still held by the
		// process but it is from before the reset, so it still must not count.
		w := demoWork(t, f, "post", "Pat Visitor", "pat@example.com", "clean push post", map[string]string{"post.txt": "hello again\n"})
		postHead := strings.TrimSpace(run(t, w, "git", "rev-parse", "HEAD"))
		if o, err := proxyPush(f, f.Proxy.newVisitor(t), w, "try/post"); err != nil {
			t.Fatalf("push after the reset: %v\n%s", err, o)
		}
		f.WaitUpstreamRev(t, "refs/heads/try/post", postHead, 20*time.Second)
		waitChain(t, f, reader, 3)
		env.learn()
		check("after a push following the reset", 3)
		// The edit-only attacker is still caught, by the chain.
		wantEditCaught(t, env.ok(tamperForm(2, "verdict", "forged-ok", "edit")), tamperEntries(t, f), 2, "verdict", "forged-ok")
	})

	env.same("at the end")
	f.cli(t, "audit", "-verify")
	if lines := grepLines(f.Logs(), "withheld"); lines != "" {
		t.Errorf("serve logs contain a \"withheld\" line:\n%s", lines)
	}
	t.Logf("%d response bodies checked; took %v", env.responses, time.Since(started).Round(time.Millisecond))
}

// With anchoring turned off the page says so, and no rewrite is claimed caught.
func TestDemoTamperAnchoringOff(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the real binary")
	}
	f := newDemoServeFixtureWith(t, demoServeOptions{
		ShippedPolicy: true, TLSProxy: true,
		TopExtra: "audit:\n  anchor_interval: 0s\n",
	})
	env := newTamperEnv(t, f, nil)
	reader := f.Proxy.newVisitor(t)
	env.learn()
	page := html.UnescapeString(env.page(reader, "anchoring off"))
	const off = "Anchoring is turned off on this gateway (audit.anchor_interval: 0s)."
	if !strings.Contains(page, off) {
		t.Fatalf("the page does not say %q:\n%s", off, page)
	}
	r := env.ok(tamperForm(1, "verdict", "forged-ok", "recompute"))
	got := resultText(t, r.Body)
	if !strings.Contains(got, strings.TrimSuffix(off, ".")+", so nothing here can catch this rewrite.") {
		t.Errorf("result = %q", got)
	}
	if strings.Contains(got, "no longer has the hash") || len(classSeqs(tamperBlocks(r.Body), "link-broken")) != 0 {
		t.Errorf("the page claims a rewrite was caught with anchoring off: %q", got)
	}
	env.same("at the end")
}
