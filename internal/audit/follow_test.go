package audit

import (
	"bytes"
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

type followSeen struct {
	seq int
	e   Entry
}

func followAppendN(t *testing.T, l *Log, prefix string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := l.Append(Entry{PushID: fmt.Sprintf("%s%d", prefix, i), Repo: "repo-a", Verdict: "release"}); err != nil {
			t.Fatal(err)
		}
	}
}

func followNewLog(t *testing.T) (string, *Log) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return path, l
}

func followCollect(f *Follower, got *[]followSeen) (int, error) {
	return f.Next(func(seq int, e Entry) { *got = append(*got, followSeen{seq, e}) })
}

func TestFollowerMatchesWalk(t *testing.T) {
	path, l := followNewLog(t)
	f := NewFollower(path)
	var got []followSeen
	if n, err := followCollect(f, &got); n != 0 || err != nil {
		t.Fatalf("empty log: n=%d err=%v", n, err)
	}
	total := 0
	for _, batch := range []int{1, 5, 0, 3, 20} {
		followAppendN(t, l, fmt.Sprintf("b%d-", total), batch)
		n, err := followCollect(f, &got)
		if err != nil || n != batch {
			t.Fatalf("batch %d: n=%d err=%v", batch, n, err)
		}
		total += batch
	}
	var want []followSeen
	wn, err := Walk(path, func(seq int, e Entry) { want = append(want, followSeen{seq, e}) })
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("follower visited %d entries, walk %d; differ", len(got), len(want))
	}
	vn, _ := Verify(path)
	if f.Count() != vn || vn != wn || vn != total {
		t.Fatalf("count=%d verify=%d walk=%d total=%d", f.Count(), vn, wn, total)
	}
	if n, err := followCollect(f, &got); n != 0 || err != nil {
		t.Fatalf("no new data: n=%d err=%v", n, err)
	}
}

func TestFollowerSeesSecondHandle(t *testing.T) {
	path, l := followNewLog(t)
	followAppendN(t, l, "a", 2)
	f := NewFollower(path)
	var got []followSeen
	followCollect(f, &got)
	l2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	followAppendN(t, l2, "other", 3)
	n, err := followCollect(f, &got)
	if err != nil || n != 3 || len(got) != 5 || got[4].seq != 5 || got[4].e.PushID != "other2" {
		t.Fatalf("n=%d err=%v got=%d", n, err, len(got))
	}
}

func TestFollowerMissingFileNotSticky(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	f := NewFollower(path)
	if _, err := f.Next(nil); err == nil {
		t.Fatal("want error for missing file")
	}
	if f.Err() != nil {
		t.Fatalf("missing file must not be sticky: %v", f.Err())
	}
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	followAppendN(t, l, "a", 2)
	if n, err := f.Next(nil); n != 2 || err != nil {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestFollowerTornTail(t *testing.T) {
	path, l := followNewLog(t)
	followAppendN(t, l, "a", 3)
	f := NewFollower(path)
	var got []followSeen
	followCollect(f, &got)

	fh, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	fh.WriteString(`{"time":"2020-01-01T00:00:00Z","push_id":"torn`)
	fh.Close()

	if n, err := followCollect(f, &got); n != 0 || err != nil || f.Err() != nil {
		t.Fatalf("torn tail: n=%d err=%v", n, err)
	}
	if n, err := followCollect(f, &got); n != 0 || err != nil {
		t.Fatalf("torn tail again: n=%d err=%v", n, err)
	}
	// Append through the Log repairs the tail, then adds one entry.
	if _, err := l.Append(Entry{PushID: "new", Verdict: "release"}); err != nil {
		t.Fatal(err)
	}
	got = nil
	n, err := followCollect(f, &got)
	if err != nil || n != 1 || got[0].seq != 4 || got[0].e.PushID != "new" {
		t.Fatalf("after repair: n=%d err=%v got=%v", n, err, got)
	}
}

func TestFollowerTruncation(t *testing.T) {
	path, l := followNewLog(t)
	followAppendN(t, l, "a", 4)
	f := NewFollower(path)
	followCollect(f, new([]followSeen))
	if err := os.Truncate(path, 10); err != nil {
		t.Fatal(err)
	}
	var got []followSeen
	n, err := followCollect(f, &got)
	if err == nil || n != 0 || f.Err() == nil {
		t.Fatalf("want sticky error, n=%d err=%v", n, err)
	}
	// Even if the file regrows, the follower stays broken.
	followAppendN(t, l, "z", 1)
	if n, err2 := followCollect(f, &got); n != 0 || err2 == nil || len(got) != 0 {
		t.Fatalf("not sticky: n=%d err=%v", n, err2)
	}
}

func TestFollowerReplacedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	followAppendN(t, l, "a", 2)
	f := NewFollower(path)
	followCollect(f, new([]followSeen))

	other := filepath.Join(dir, "other.jsonl")
	l2, err := Open(other)
	if err != nil {
		t.Fatal(err)
	}
	followAppendN(t, l2, "different", 5)
	l2.Close()
	if err := os.Rename(other, path); err != nil {
		t.Fatal(err)
	}
	var got []followSeen
	if n, err := followCollect(f, &got); err == nil || n != 0 || len(got) != 0 {
		t.Fatalf("want error, n=%d err=%v", n, err)
	}
	if f.Err() == nil {
		t.Fatal("not sticky")
	}
}

func TestFollowerRewriteInPlace(t *testing.T) {
	path, l := followNewLog(t)
	followAppendN(t, l, "a", 3)
	f := NewFollower(path)
	followCollect(f, new([]followSeen))

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Alter one character of the last entry's repo name, keeping the length.
	i := bytes.LastIndex(b, []byte("repo-a"))
	b[i+5] = 'b'
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := f.Next(nil); err == nil || n != 0 {
		t.Fatalf("want error, n=%d err=%v", n, err)
	}
	if f.Err() == nil {
		t.Fatal("not sticky")
	}
}

func TestFollowerChainBreak(t *testing.T) {
	path, l := followNewLog(t)
	followAppendN(t, l, "a", 2)
	f := NewFollower(path)
	followCollect(f, new([]followSeen))

	followAppendN(t, l, "good", 2)
	bad := Entry{PushID: "bad", Verdict: "release", PrevHash: "deadbeef"}
	bad.Hash = hashEntry(bad)
	line, _ := json.Marshal(bad)
	line = append(line, 0x0a)
	fh, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	fh.Write(line)
	fh.Close()

	var got []followSeen
	n, err := followCollect(f, &got)
	if err == nil || n != 2 || len(got) != 2 || got[1].seq != 4 || f.Count() != 4 {
		t.Fatalf("n=%d err=%v got=%d count=%d", n, err, len(got), f.Count())
	}
	if f.Err() == nil {
		t.Fatal("not sticky")
	}
	if n, err2 := followCollect(f, &got); n != 0 || err2 == nil || len(got) != 2 {
		t.Fatalf("not sticky: n=%d err=%v", n, err2)
	}
}

func TestFollowerConcurrentAppends(t *testing.T) {
	path, l0 := followNewLog(t)
	_ = l0
	const writers, each = 4, 25
	logs := make([]*Log, writers)
	for i := range logs {
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		logs[i] = l
	}
	f := NewFollower(path)
	var got []followSeen
	done := make(chan struct{})
	var rwg sync.WaitGroup
	rwg.Add(1)
	go func() {
		defer rwg.Done()
		for {
			if _, err := followCollect(f, &got); err != nil {
				t.Errorf("Next: %v", err)
				return
			}
			select {
			case <-done:
				return
			default:
			}
		}
	}()
	var wwg sync.WaitGroup
	for w, l := range logs {
		wwg.Add(1)
		go func() {
			defer wwg.Done()
			for i := 0; i < each; i++ {
				if _, err := l.Append(padded(fmt.Sprintf("w%d-%d", w, i), 8)); err != nil {
					t.Errorf("append: %v", err)
					return
				}
			}
		}()
	}
	wwg.Wait()
	close(done)
	rwg.Wait()
	if _, err := followCollect(f, &got); err != nil {
		t.Fatal(err)
	}
	vn, err := Verify(path)
	if err != nil {
		t.Fatal(err)
	}
	if f.Count() != vn || vn != writers*each || len(got) != vn {
		t.Fatalf("count=%d verify=%d visited=%d", f.Count(), vn, len(got))
	}
	for i, s := range got {
		if s.seq != i+1 {
			t.Fatalf("seq[%d]=%d", i, s.seq)
		}
	}
}

func TestFollowerSentinelErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := l.Append(Entry{Time: time.Now().UTC(), PushID: "p", Verdict: "release"}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()

	f := NewFollower(path)
	if _, err := f.Next(nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Next(nil); !errors.Is(err, ErrLogShrank) {
		t.Fatalf("shrink: %v", err)
	}

	l2, err := Open(path + "2")
	if err != nil {
		t.Fatal(err)
	}
	l2.Append(Entry{Time: time.Now().UTC(), PushID: "p", Verdict: "release"})
	l2.Close()
	f = NewFollower(path + "2")
	if _, err := f.Next(nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+"2"); err != nil { // a different file takes the name
		t.Fatal(err)
	}
	if _, err := f.Next(nil); !errors.Is(err, ErrLogReplaced) || !strings.HasSuffix(err.Error(), "(different file)") {
		t.Fatalf("replace: %v", err)
	}
}
