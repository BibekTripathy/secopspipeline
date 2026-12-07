package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// Rewrite simulates an attacker editing a COPY of a log, for demonstrations
// and tests. It never modifies log and never touches a file; it returns a new
// slice.
//
// Lines are split and numbered exactly as the verifier does (split on '\n',
// one trailing '\r' dropped, empty lines skipped and not numbered). Lines it
// does not rewrite are copied byte for byte.
//
// With rechain=false only entry seq is re-encoded with the edit; its stored
// PrevHash and Hash are kept, so the verifier reports a content hash mismatch
// at seq. With rechain=true (the smarter attacker) entries seq..n are
// re-sealed with seal, so the rewritten log verifies on its own and only an
// externally published anchor can expose it.
func Rewrite(log []byte, seq int, edit func(*Entry) error, rechain bool) ([]byte, error) {
	type span struct{ start, end, next int } // content [start,end), next line starts at next
	var lines []span
	for pos := 0; pos < len(log); {
		end := len(log)
		next := len(log)
		if i := bytes.IndexByte(log[pos:], '\n'); i >= 0 {
			end = pos + i
			next = end + 1
		}
		cEnd := end
		if cEnd > pos && log[cEnd-1] == '\r' {
			cEnd--
		}
		if cEnd > pos {
			lines = append(lines, span{pos, end, next})
		}
		pos = next
	}
	n := len(lines)
	if seq < 1 || seq > n {
		return nil, fmt.Errorf("rewrite: seq %d out of range 1..%d", seq, n)
	}
	content := func(i int) []byte { // 1-based, '\r' dropped
		l := lines[i-1]
		c := log[l.start:l.end]
		return bytes.TrimSuffix(c, []byte("\r"))
	}
	apply := func(e *Entry) error {
		if edit != nil {
			if err := edit(e); err != nil {
				return err
			}
		}
		if e.Time.IsZero() {
			return errors.New("rewrite: edited entry has a zero time")
		}
		return nil
	}

	first := seq
	prev := GenesisHash
	if rechain && seq > 1 {
		var p Entry
		if err := json.Unmarshal(content(seq-1), &p); err != nil {
			return nil, fmt.Errorf("rewrite: entry %d: %w", seq-1, err)
		}
		prev = p.Hash
	}

	out := make([]byte, 0, len(log)+256)
	out = append(out, log[:lines[first-1].start]...)
	if !rechain {
		var e Entry
		if err := json.Unmarshal(content(seq), &e); err != nil {
			return nil, fmt.Errorf("rewrite: entry %d: %w", seq, err)
		}
		if err := apply(&e); err != nil {
			return nil, err
		}
		b, err := json.Marshal(e)
		if err != nil {
			return nil, fmt.Errorf("rewrite: marshal entry %d: %w", seq, err)
		}
		l := lines[seq-1]
		out = append(out, b...)
		if l.next > l.end { // had a '\n'
			out = append(out, '\n')
		}
		out = append(out, log[l.next:]...)
		return out, nil
	}
	for i := seq; i <= n; i++ {
		var e Entry
		if err := json.Unmarshal(content(i), &e); err != nil {
			return nil, fmt.Errorf("rewrite: entry %d: %w", i, err)
		}
		if i == seq {
			if err := apply(&e); err != nil {
				return nil, err
			}
		}
		sealed, line, err := seal(e, prev)
		if err != nil {
			return nil, err
		}
		prev = sealed.Hash
		out = append(out, line...)
	}
	return out, nil
}
