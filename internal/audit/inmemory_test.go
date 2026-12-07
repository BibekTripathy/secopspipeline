package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// buildLog writes n entries with Log.Append and returns the file's bytes.
func buildLog(t *testing.T, n int) (string, []byte) {
	t.Helper()
	l, path := openT(t)
	base := time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC)
	for i := 1; i <= n; i++ {
		_, err := l.Append(Entry{
			Time:    base.Add(time.Duration(i) * time.Minute),
			PushID:  fmt.Sprintf("push-%d", i),
			Repo:    fmt.Sprintf("org/repo-%d", i),
			Ref:     "refs/heads/main",
			Verdict: []string{"release", "block", "hold"}[i%3],
			Actor:   "a",
			Reasons: []string{"r<&>"},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, b
}

// indepHash computes the content hash without hashEntry.
func indepHash(t *testing.T, e Entry) string {
	t.Helper()
	e.Hash = ""
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func entriesOf(t *testing.T, b []byte) []Entry {
	t.Helper()
	var out []Entry
	if _, err := WalkBytes(b, func(_ int, e Entry) { out = append(out, e) }); err != nil {
		t.Fatalf("walk: %v", err)
	}
	return out
}

func keepLines(b []byte) [][]byte { return bytes.SplitAfter(b, []byte("\n")) }

func TestVerifyBytesEquivalentToVerify(t *testing.T) {
	_, orig := buildLog(t, 12)
	lines := keepLines(orig) // last element is empty
	lines = lines[:len(lines)-1]
	join := func(ls [][]byte) []byte { return bytes.Join(ls, nil) }
	cp := func() [][]byte {
		out := make([][]byte, len(lines))
		for i, l := range lines {
			out[i] = append([]byte(nil), l...)
		}
		return out
	}

	fixtures := map[string][]byte{"intact": orig, "empty": nil}
	{
		ls := cp()
		ls[5] = bytes.Replace(ls[5], []byte(`"verdict":"`), []byte(`"verdict":"x`), 1)
		fixtures["edited middle"] = join(ls)
	}
	{
		ls := cp()
		var e Entry
		json.Unmarshal(ls[6], &e)
		e.PrevHash = strings.Repeat("a", 64)
		b, _ := json.Marshal(e)
		ls[6] = append(b, '\n')
		fixtures["prev_hash change"] = join(ls)
	}
	{
		ls := cp()
		ls[3], ls[4] = ls[4], ls[3]
		fixtures["swapped"] = join(ls)
	}
	{
		ls := cp()
		fixtures["deleted middle"] = join(append(ls[:5], ls[6:]...))
	}
	{
		ls := cp()
		ls[7] = []byte("{not json\n")
		fixtures["invalid json"] = join(ls)
	}
	{
		ls := cp()
		var out [][]byte
		for _, l := range ls {
			out = append(out, l, []byte("\n"))
		}
		fixtures["blank lines"] = join(out)
	}
	{
		ls := cp()
		ls[2] = append(bytes.TrimSuffix(ls[2], []byte("\n")), '\r', '\n')
		fixtures["crlf"] = join(ls)
	}
	fixtures["unterminated final"] = bytes.TrimSuffix(orig, []byte("\n"))

	for name, b := range fixtures {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "a.jsonl")
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}
			n1, err1 := Verify(path)
			n2, err2 := VerifyBytes(b)
			if n1 != n2 {
				t.Errorf("count: Verify=%d VerifyBytes=%d", n1, n2)
			}
			if (err1 == nil) != (err2 == nil) || (err1 != nil && err1.Error() != err2.Error()) {
				t.Errorf("error: Verify=%v VerifyBytes=%v", err1, err2)
			}
			var c1, c2 *ChainError
			a1, a2 := errors.As(err1, &c1), errors.As(err2, &c2)
			if a1 != a2 {
				t.Fatalf("errors.As differs: %v vs %v", a1, a2)
			}
			if a1 && !reflect.DeepEqual(c1, c2) {
				t.Errorf("ChainError differs: %+v vs %+v", c1, c2)
			}
			if name == "intact" || name == "empty" || name == "blank lines" || name == "crlf" || name == "unterminated final" {
				if err1 != nil {
					t.Errorf("fixture should verify: %v", err1)
				}
			} else if err1 == nil {
				t.Errorf("fixture should fail verification")
			}
			// WalkBytes visits what Walk visits.
			type vis struct {
				seq int
				e   Entry
			}
			var v1, v2 []vis
			Walk(path, func(s int, e Entry) { v1 = append(v1, vis{s, e}) })
			WalkBytes(b, func(s int, e Entry) { v2 = append(v2, vis{s, e}) })
			if !reflect.DeepEqual(v1, v2) {
				t.Errorf("visit sequences differ: %d vs %d", len(v1), len(v2))
			}
		})
	}
}

func TestChainErrorFields(t *testing.T) {
	_, orig := buildLog(t, 6)
	ents := entriesOf(t, orig)
	lines := keepLines(orig)

	t.Run("content hash", func(t *testing.T) {
		e := ents[2]
		e.Verdict = "tampered"
		b, _ := json.Marshal(e) // stored hash kept
		ls := append([][]byte(nil), lines...)
		ls[2] = append(b, '\n')
		n, err := VerifyBytes(bytes.Join(ls, nil))
		var ce *ChainError
		if !errors.As(err, &ce) || n != 2 {
			t.Fatalf("n=%d err=%v", n, err)
		}
		if ce.Kind != ChainContentHash || ce.Seq != 3 || ce.Stored != ents[2].Hash || ce.Recomputed != indepHash(t, e) {
			t.Errorf("got %+v", ce)
		}
		if ce.Error() != fmt.Sprintf("entry 3 (%s): content hash mismatch", e.PushID) {
			t.Errorf("text %q", ce.Error())
		}
	})
	t.Run("prev hash", func(t *testing.T) {
		ls := append([][]byte(nil), lines...)
		ls = append(ls[:2], ls[3:]...) // delete entry 3
		n, err := VerifyBytes(bytes.Join(ls, nil))
		var ce *ChainError
		if !errors.As(err, &ce) || n != 2 {
			t.Fatalf("n=%d err=%v", n, err)
		}
		if ce.Kind != ChainPrevHash || ce.Seq != 3 || ce.Stored != ents[2].Hash || ce.Recomputed != ents[1].Hash {
			t.Errorf("got %+v", ce)
		}
		want := fmt.Sprintf("entry 3 (%s): chain broken, prev_hash=%s want %s", ents[3].PushID, ents[2].Hash, ents[1].Hash)
		if ce.Error() != want {
			t.Errorf("text %q want %q", ce.Error(), want)
		}
	})
	t.Run("parse", func(t *testing.T) {
		ls := append([][]byte(nil), lines...)
		ls[1] = []byte("{oops\n")
		n, err := VerifyBytes(bytes.Join(ls, nil))
		var ce *ChainError
		var se *json.SyntaxError
		if !errors.As(err, &ce) || n != 1 || ce.Kind != ChainParse || ce.Seq != 2 || ce.Err == nil {
			t.Fatalf("n=%d err=%v ce=%+v", n, err, ce)
		}
		if !errors.As(err, &se) {
			t.Errorf("no *json.SyntaxError in chain: %v", err)
		}
	})
}

func TestChainErrorThroughOtherEntryPoints(t *testing.T) {
	path, orig := buildLog(t, 4)
	bad := bytes.Replace(orig, []byte(`"verdict":"`), []byte(`"verdict":"x`), 2)
	if err := os.WriteFile(path, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(name string, err error) {
		var ce *ChainError
		if !errors.As(err, &ce) {
			t.Errorf("%s: errors.As failed: %v", name, err)
		}
	}
	_, err := Verify(path)
	check("Verify", err)
	_, err = Walk(path, nil)
	check("Walk", err)
	snap, _ := Snapshot(path)
	_, err = WalkSnapshot(path, snap, nil)
	check("WalkSnapshot", err)
	_, err = VerifyAnchors(path, nil)
	check("VerifyAnchors", err)
	_, err = NewFollower(path).Next(nil)
	check("Follower.Next", err)
}

var tamperFields = map[string]func(*Entry){
	"verdict": func(e *Entry) { e.Verdict = e.Verdict + "-x" },
	"repo":    func(e *Entry) { e.Repo = "evil/" + e.Repo },
	"time":    func(e *Entry) { e.Time = e.Time.Add(time.Hour) },
}

func TestRewriteEditMode(t *testing.T) {
	_, orig := buildLog(t, 12)
	keep := append([]byte(nil), orig...)
	ents := entriesOf(t, orig)
	n := len(ents)
	for name, mut := range tamperFields {
		for k := 1; k <= n; k++ {
			out, err := Rewrite(orig, k, func(e *Entry) error { mut(e); return nil }, false)
			if err != nil {
				t.Fatalf("%s k=%d: %v", name, k, err)
			}
			if !bytes.Equal(orig, keep) {
				t.Fatal("input modified")
			}
			cnt, err := VerifyBytes(out)
			var ce *ChainError
			if !errors.As(err, &ce) || cnt != k-1 {
				t.Fatalf("%s k=%d: cnt=%d err=%v", name, k, cnt, err)
			}
			edited := ents[k-1]
			mut(&edited)
			if ce.Seq != k || ce.Kind != ChainContentHash || ce.Stored != ents[k-1].Hash || ce.Recomputed != indepHash(t, edited) {
				t.Errorf("%s k=%d: %+v", name, k, ce)
			}
			if ce.Recomputed == ce.Stored {
				t.Errorf("%s k=%d: edit did not change hash", name, k)
			}
			ol, nl := keepLines(orig), keepLines(out)
			if len(ol) != len(nl) {
				t.Fatalf("line count %d vs %d", len(ol), len(nl))
			}
			for i := range ol {
				if i != k-1 && !bytes.Equal(ol[i], nl[i]) {
					t.Errorf("%s k=%d: line %d changed", name, k, i+1)
				}
			}
			if bytes.Equal(ol[k-1], nl[k-1]) {
				t.Errorf("%s k=%d: line not rewritten", name, k)
			}
		}
	}
}

func TestRewriteRechainMode(t *testing.T) {
	_, orig := buildLog(t, 12)
	keep := append([]byte(nil), orig...)
	ents := entriesOf(t, orig)
	n := len(ents)
	for name, mut := range tamperFields {
		for k := 1; k <= n; k++ {
			out, err := Rewrite(orig, k, func(e *Entry) error { mut(e); return nil }, true)
			if err != nil {
				t.Fatalf("%s k=%d: %v", name, k, err)
			}
			if !bytes.Equal(orig, keep) {
				t.Fatal("input modified")
			}
			if cnt, err := VerifyBytes(out); err != nil || cnt != n {
				t.Fatalf("%s k=%d: VerifyBytes = %d, %v", name, k, cnt, err)
			}
			ol, nl := keepLines(orig), keepLines(out)
			for i := 0; i < k-1; i++ {
				if !bytes.Equal(ol[i], nl[i]) {
					t.Errorf("%s k=%d: earlier line %d changed", name, k, i+1)
				}
			}
			for a := 1; a <= n; a++ {
				anchor := Anchor{Seq: a, Hash: ents[a-1].Hash, Time: time.Now()}
				rep, err := VerifyAnchorsBytes(out, []Anchor{anchor})
				if err != nil {
					t.Fatal(err)
				}
				want := 0
				if a >= k {
					want = 1
				}
				if len(rep.Problems) != want || rep.Checked != 1 || rep.Entries != n {
					t.Errorf("%s k=%d A=%d: report %+v, want %d problems", name, k, a, rep, want)
				}
			}
		}
	}
}

func TestRewriteIdentityRoundTrip(t *testing.T) {
	_, orig := buildLog(t, 12)
	for _, rechain := range []bool{false, true} {
		for k := 1; k <= 12; k++ {
			out, err := Rewrite(orig, k, func(*Entry) error { return nil }, rechain)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out, orig) {
				t.Fatalf("rechain=%v k=%d: identity edit changed bytes", rechain, k)
			}
		}
	}
}

func TestRewritePreservesOddLines(t *testing.T) {
	_, orig := buildLog(t, 4)
	ls := keepLines(orig)
	// blank line, CRLF on entry 2, unterminated entry 4.
	in := bytes.Join([][]byte{
		ls[0], []byte("\n"),
		bytes.TrimSuffix(ls[1], []byte("\n")), []byte("\r\n"),
		ls[2], []byte("\r\n"),
		bytes.TrimSuffix(ls[3], []byte("\n")),
	}, nil)
	if n, err := VerifyBytes(in); err != nil || n != 4 {
		t.Fatalf("fixture: %d %v", n, err)
	}
	// Edit mode on 3: everything else byte for byte.
	out, err := Rewrite(in, 3, func(e *Entry) error { e.Verdict = "z"; return nil }, false)
	if err != nil {
		t.Fatal(err)
	}
	// Offsets of entry 3 and 4 in in: blank, CRLF entry 2 and CRLF entry 3 precede them.
	off3 := len(ls[0]) + 1 + (len(ls[1]) - 1) + 2
	off4 := off3 + (len(ls[2]) - 1) + 2
	if !bytes.HasPrefix(out, in[:off3]) {
		t.Errorf("prefix not preserved")
	}
	if !bytes.HasSuffix(out, in[off4:]) || bytes.HasSuffix(out, []byte("\n")) {
		t.Errorf("unterminated final line not preserved")
	}
	// Edit the unterminated last entry: still unterminated.
	out, err = Rewrite(in, 4, func(e *Entry) error { e.Verdict = "z"; return nil }, false)
	if err != nil || bytes.HasSuffix(out, []byte("\n")) {
		t.Errorf("last-line edit: err=%v terminated=%v", err, bytes.HasSuffix(out, []byte("\n")))
	}
	// Edit a CRLF line: line ending kept ('\n' content; '\r' dropped is allowed
	// only if the line is rewritten). Others untouched.
	out, err = Rewrite(in, 2, func(e *Entry) error { e.Verdict = "z"; return nil }, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(out, in[off3:]) {
		t.Errorf("lines after edit not preserved")
	}
	// Rechain with odd lines verifies.
	out, err = Rewrite(in, 2, func(e *Entry) error { e.Verdict = "z"; return nil }, true)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := VerifyBytes(out); err != nil || n != 4 {
		t.Errorf("rechain odd: %d %v", n, err)
	}
}

func TestRewriteErrors(t *testing.T) {
	_, orig := buildLog(t, 5)
	noop := func(*Entry) error { return nil }
	for _, rechain := range []bool{false, true} {
		if _, err := Rewrite(orig, 0, noop, rechain); err == nil {
			t.Error("seq 0 accepted")
		}
		if _, err := Rewrite(orig, 6, noop, rechain); err == nil {
			t.Error("seq n+1 accepted")
		}
		if _, err := Rewrite(orig, 2, func(e *Entry) error { e.Time = time.Time{}; return nil }, rechain); err == nil {
			t.Error("zero time accepted")
		}
		want := errors.New("boom")
		if _, err := Rewrite(orig, 2, func(*Entry) error { return want }, rechain); !errors.Is(err, want) {
			t.Errorf("edit error not returned: %v", err)
		}
		// Unparsable line that must be parsed.
		ls := keepLines(orig)
		ls[2] = []byte("garbage\n")
		bad := bytes.Join(ls, nil)
		if _, err := Rewrite(bad, 3, noop, rechain); err == nil {
			t.Errorf("rechain=%v: unparsable target accepted", rechain)
		}
	}
	// Rechain also needs entry seq-1 and later entries; edit mode does not.
	ls := keepLines(orig)
	ls[1] = []byte("garbage\n")
	bad := bytes.Join(ls, nil)
	if _, err := Rewrite(bad, 3, noop, true); err == nil {
		t.Error("rechain with unparsable seq-1 accepted")
	}
	if _, err := Rewrite(bad, 1, noop, true); err == nil {
		t.Error("rechain with unparsable later entry accepted")
	}
	if _, err := Rewrite(bad, 3, noop, false); err != nil {
		t.Errorf("edit mode should not parse other lines: %v", err)
	}
}

func TestReadSnapshot(t *testing.T) {
	path, orig := buildLog(t, 8)
	before, _ := os.Stat(path)
	for i := 0; i < 50; i++ {
		b, snap, err := ReadSnapshot(path, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b, orig) || snap.Size != int64(len(orig)) {
			t.Fatal("copy differs from file")
		}
		b[0] ^= 0xff // the copy is private
	}
	after, _ := os.Stat(path)
	disk, _ := os.ReadFile(path)
	if !bytes.Equal(disk, orig) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		t.Error("file changed by ReadSnapshot")
	}
	_, snap, err := ReadSnapshot(path, int64(len(orig))-1)
	if !errors.Is(err, ErrTooLarge) || snap.Size != int64(len(orig)) {
		t.Errorf("too large: err=%v snap=%+v", err, snap)
	}
	if !strings.Contains(err.Error(), fmt.Sprint(len(orig))) {
		t.Errorf("message lacks size: %v", err)
	}
	if _, _, err := ReadSnapshot(path, int64(len(orig))); err != nil {
		t.Errorf("size == max should pass: %v", err)
	}
	disk, _ = os.ReadFile(path)
	after, _ = os.Stat(path)
	if !bytes.Equal(disk, orig) || !before.ModTime().Equal(after.ModTime()) {
		t.Error("file changed after too-large refusal")
	}
	if _, _, err := ReadSnapshot(filepath.Join(t.TempDir(), "missing"), 10); err == nil {
		t.Error("missing file accepted")
	}
	// A torn tail is not repaired.
	torn := append(append([]byte(nil), orig...), []byte(`{"torn`)...)
	os.WriteFile(path, torn, 0o600)
	b, _, err := ReadSnapshot(path, 1<<20)
	disk, _ = os.ReadFile(path)
	if err != nil || !bytes.Equal(b, torn) || !bytes.Equal(disk, torn) {
		t.Error("torn tail repaired or altered")
	}
	if m, _ := filepath.Glob(path + ".torn-*"); len(m) != 0 {
		t.Error("sidecar created")
	}
}

func TestReadSnapshotConcurrentAppends(t *testing.T) {
	l, path := openT(t)
	appendN(t, l, "seed")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 400; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := l.Append(padded(fmt.Sprintf("w%d", i), 1)); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for i := 0; i < 100; i++ {
		b, snap, err := ReadSnapshot(path, 1<<30)
		if err != nil {
			t.Error(err)
			break
		}
		if int64(len(b)) != snap.Size {
			t.Errorf("len %d != snap %d", len(b), snap.Size)
			break
		}
		if _, err := VerifyBytes(b); err != nil {
			t.Errorf("copy %d does not verify: %v", i, err)
			break
		}
	}
	close(stop)
	wg.Wait()
}

type errSink struct{}

func (errSink) Publish(context.Context, Anchor) error { return errors.New("nope") }

func TestRecordingSink(t *testing.T) {
	t.Run("only successes", func(t *testing.T) {
		r := NewRecordingSink(errSink{})
		if err := r.Publish(context.Background(), Anchor{Seq: 1}); err == nil {
			t.Fatal("error swallowed")
		}
		if len(r.Anchors()) != 0 {
			t.Error("failed publish recorded")
		}
		inner := &fakeSink{}
		r = NewRecordingSink(inner)
		r.Publish(context.Background(), Anchor{Seq: 1})
		if len(inner.got) != 1 || len(r.Anchors()) != 1 {
			t.Error("not forwarded and recorded")
		}
		r = NewRecordingSink(nil)
		if err := r.Publish(context.Background(), Anchor{Seq: 1}); err != nil || len(r.Anchors()) != 1 {
			t.Error("nil next")
		}
	})
	t.Run("bounded newest in order", func(t *testing.T) {
		r := NewRecordingSink(nil)
		for i := 1; i <= 100; i++ {
			r.Publish(context.Background(), Anchor{Seq: i})
		}
		got := r.Anchors()
		if len(got) != 32 {
			t.Fatalf("len %d", len(got))
		}
		for i, a := range got {
			if a.Seq != 69+i {
				t.Fatalf("pos %d seq %d", i, a.Seq)
			}
		}
	})
	t.Run("copy", func(t *testing.T) {
		r := NewRecordingSink(nil)
		r.Publish(context.Background(), Anchor{Seq: 1})
		a := r.Anchors()
		a[0].Seq = 99
		if r.Anchors()[0].Seq != 1 {
			t.Error("Anchors exposes internal slice")
		}
	})
	t.Run("concurrent", func(t *testing.T) {
		r := NewRecordingSink(nil)
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(2)
			go func() {
				defer wg.Done()
				for i := 0; i < 200; i++ {
					r.Publish(context.Background(), Anchor{Seq: i + 1})
				}
			}()
			go func() {
				defer wg.Done()
				for i := 0; i < 200; i++ {
					if len(r.Anchors()) > 32 {
						t.Error("over bound")
					}
				}
			}()
		}
		wg.Wait()
	})
	t.Run("with anchorer", func(t *testing.T) {
		l, path := openT(t)
		appendN(t, l, "a", "b")
		r := NewRecordingSink(&fakeSink{})
		an := NewAnchorer(l, r, nil)
		if err := an.Tick(context.Background()); err != nil {
			t.Fatal(err)
		}
		got := r.Anchors()
		if len(got) != 1 || got[0].Seq != 2 {
			t.Fatalf("anchors %+v", got)
		}
		b, _, _ := ReadSnapshot(path, 1<<20)
		rep, err := VerifyAnchorsBytes(b, got)
		if err != nil || len(rep.Problems) != 0 || rep.Checked != 1 {
			t.Errorf("report %+v %v", rep, err)
		}
	})
}

func TestVerifyAnchorsBytesEqualsFile(t *testing.T) {
	path, orig := buildLog(t, 6)
	ents := entriesOf(t, orig)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	sets := map[string][]Anchor{
		"none":     nil,
		"matching": {{Seq: 3, Hash: ents[2].Hash, Time: t0}, {Seq: 6, Hash: ents[5].Hash, Time: t0}},
		"mismatch": {{Seq: 3, Hash: ents[4].Hash, Time: t0}},
		"beyond":   {{Seq: 9, Hash: ents[5].Hash, Time: t0}},
		"mixed":    {{Seq: 2, Hash: ents[1].Hash, Time: t0}, {Seq: 2, Hash: strings.Repeat("c", 64), Time: t0}, {Seq: 7, Hash: "x", Time: t0}},
	}
	for name, as := range sets {
		r1, e1 := VerifyAnchors(path, as)
		r2, e2 := VerifyAnchorsBytes(orig, as)
		if !reflect.DeepEqual(r1, r2) || !reflect.DeepEqual(e1, e2) {
			t.Errorf("%s: %+v,%v vs %+v,%v", name, r1, e1, r2, e2)
		}
	}
	// Broken chain: error and count agree.
	bad := bytes.Replace(orig, []byte(`"verdict":"`), []byte(`"verdict":"x`), 3)
	os.WriteFile(path, bad, 0o600)
	r1, e1 := VerifyAnchors(path, sets["matching"])
	r2, e2 := VerifyAnchorsBytes(bad, sets["matching"])
	if e1 == nil || e2 == nil || e1.Error() != e2.Error() || r1.Entries != r2.Entries {
		t.Errorf("broken: %+v,%v vs %+v,%v", r1, e1, r2, e2)
	}
}
