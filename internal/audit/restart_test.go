package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func seed(t *testing.T, path string, n int) string {
	t.Helper()
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var head string
	for i := range n {
		e, err := l.Append(Entry{PushID: "p" + string(rune('a'+i)), Verdict: "released", Actor: "u"})
		if err != nil {
			t.Fatal(err)
		}
		head = e.Hash
	}
	return head
}

func TestRestartChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	head := seed(t, path, 3)
	wantN, err := Verify(path)
	if err != nil || wantN != 3 {
		t.Fatalf("seed: %d, %v", wantN, err)
	}

	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var cbN int
	var cbH string
	_, n, h, err := RestartChain(path, func(c int, hd string) Entry {
		cbN, cbH = c, hd
		return Entry{Time: at, PushID: "demo-reset-x", Actor: "system", Verdict: "demo-reset", Reasons: []string{"r"}}
	})
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 || h != head {
		t.Errorf("prev = %d %s, want 3 %s", n, h, head)
	}
	if cbN != 3 || cbH != head {
		t.Errorf("callback saw %d %s, want 3 %s", cbN, cbH, head)
	}
	var got []Entry
	cnt, err := Walk(path, func(_ int, e Entry) { got = append(got, e) })
	if err != nil || cnt != 1 {
		t.Fatalf("new log: %d, %v; want 1 entry verifying", cnt, err)
	}
	if got[0].PrevHash != GenesisHash || got[0].PushID != "demo-reset-x" || !got[0].Time.Equal(at) {
		t.Errorf("first entry = %+v", got[0])
	}
}

func TestRestartChainDefaultsTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	before := time.Now().UTC().Add(-time.Second)
	if _, _, _, err := RestartChain(path, fixedEntry(Entry{PushID: "x", Verdict: "demo-reset"})); err != nil {
		t.Fatal(err)
	}
	var e Entry
	Walk(path, func(_ int, x Entry) { e = x })
	if e.Time.Before(before) || e.Time.Location() != time.UTC {
		t.Errorf("time = %v", e.Time)
	}
}

func TestRestartChainMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	_, n, h, err := RestartChain(path, fixedEntry(Entry{PushID: "x", Verdict: "demo-reset"}))
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 || h != GenesisHash {
		t.Errorf("prev = %d %s, want 0 genesis", n, h)
	}
	if c, err := Verify(path); err != nil || c != 1 {
		t.Errorf("Verify = %d, %v", c, err)
	}
}

func TestRestartChainBrokenChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	seed(t, path, 3)
	b, _ := os.ReadFile(path)
	// Corrupt the third entry's content so its hash no longer matches.
	lines := splitLines(b)
	lines[2] = replaceOnce(lines[2], `"actor":"u"`, `"actor":"evil"`)
	if err := os.WriteFile(path, joinLines(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	wantN, _ := Walk(path, nil)
	if wantN != 2 {
		t.Fatalf("setup: verified prefix = %d, want 2", wantN)
	}
	var wantHead string
	Walk(path, func(_ int, e Entry) { wantHead = e.Hash })

	_, n, h, err := RestartChain(path, fixedEntry(Entry{PushID: "x", Verdict: "demo-reset"}))
	if err != nil {
		t.Fatalf("RestartChain on a broken chain: %v", err)
	}
	if n != 2 || h != wantHead {
		t.Errorf("prev = %d %s, want 2 %s", n, h, wantHead)
	}
	if c, err := Verify(path); err != nil || c != 1 {
		t.Errorf("after restart Verify = %d, %v; want 1, nil", c, err)
	}
}

func TestRestartChainKeepsOtherHandlesWorking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, id := range []string{"a", "b", "c"} {
		if _, err := l.Append(Entry{PushID: id, Verdict: "released"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, err := RestartChain(path, fixedEntry(Entry{PushID: "reset", Verdict: "demo-reset"})); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(Entry{PushID: "after", Verdict: "released"}); err != nil {
		t.Fatalf("Append on the handle opened before the restart: %v", err)
	}
	var ids []string
	n, err := Walk(path, func(_ int, e Entry) { ids = append(ids, e.PushID) })
	if err != nil || n != 2 {
		t.Fatalf("Verify = %d, %v; want 2 entries, nil", n, err)
	}
	if ids[0] != "reset" || ids[1] != "after" {
		t.Errorf("ids = %v", ids)
	}
}

func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, c := range b {
		if c == '\n' {
			out = append(out, b[start:i])
			start = i + 1
		}
	}
	return out
}

func joinLines(ls [][]byte) []byte {
	var out []byte
	for _, l := range ls {
		out = append(out, l...)
		out = append(out, '\n')
	}
	return out
}

func replaceOnce(b []byte, old, new string) []byte {
	s := string(b)
	i := indexOf(s, old)
	return []byte(s[:i] + new + s[i+len(old):])
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	panic("substring not found: " + sub)
}

func fixedEntry(e Entry) func(int, string) Entry { return func(int, string) Entry { return e } }

// The entry is built from what RestartChain measures under its lock: entries
// appended right before the restart are in the count, head and the written
// entry's reason, and the result matches what Walk saw just before.
func TestRestartChainEntryUsesLockedMeasurement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var last Entry
	for _, id := range []string{"a", "b", "c"} {
		if last, err = l.Append(Entry{PushID: id, Verdict: "released"}); err != nil {
			t.Fatal(err)
		}
	}
	w, n, h, err := RestartChain(path, func(c int, hd string) Entry {
		return Entry{PushID: "r", Verdict: "demo-reset", Reasons: []string{fmt.Sprintf("previous chain: %d entries, head %s", c, hd)}}
	})
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 || h != last.Hash {
		t.Errorf("measured %d %s, want 3 %s", n, h, last.Hash)
	}
	want := fmt.Sprintf("previous chain: 3 entries, head %s", last.Hash)
	if len(w.Reasons) != 1 || w.Reasons[0] != want || w.PrevHash != GenesisHash || w.Hash == "" {
		t.Errorf("written entry = %+v, want reason %q", w, want)
	}
	var onDisk Entry
	if c, err := Walk(path, func(_ int, e Entry) { onDisk = e }); err != nil || c != 1 || onDisk.Hash != w.Hash {
		t.Errorf("on disk: %d, %v, hash %s; want the returned entry %s", c, err, onDisk.Hash, w.Hash)
	}
}
