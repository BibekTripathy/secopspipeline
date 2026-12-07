package audit

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
)

// Sentinels for the two breaks a demo reset produces, so callers can tell them
// from corruption with errors.Is.
var (
	ErrLogShrank   = errors.New("audit log shrank")
	ErrLogReplaced = errors.New("audit log was replaced")
)

// Follower reads a log incrementally: each Next reads only the bytes appended
// since the previous call, verifying that they continue the hash chain.
//
// A Follower is NOT safe for concurrent use; callers must serialise calls. It
// is safe against concurrent writers in this and other processes, because it
// only reads below a Snapshot.
//
// Beyond the chain rules Walk applies, a Follower detects that the log was
// shrunk, replaced by another file, or had its last consumed entry rewritten in
// place. Those, and any chain/parse/hash failure, are sticky: the Follower is
// broken and never advances again. A missing file is not sticky: Next returns
// the open error and works once the log exists.
type Follower struct {
	filename string
	offset   int64 // end of the last consumed line, including its newline
	count    int
	last     string // hash of the last consumed entry (GenesisHash when none)

	// Where the last consumed entry's line (without newline) sits, and the
	// hash it chained from, so a rewrite in place can be detected cheaply.
	lastStart, lastEnd int64
	lastPrev           string

	id     os.FileInfo // identity of the file at first open
	broken error
}

// NewFollower returns a Follower positioned at the start of the log.
func NewFollower(filename string) *Follower {
	return &Follower{filename: filename, last: GenesisHash}
}

// Count is the number of valid entries consumed so far.
func (f *Follower) Count() int { return f.count }

// Err is the sticky error, or nil while the Follower is healthy.
func (f *Follower) Err() error { return f.broken }

func (f *Follower) fail(err error) (int, error) {
	f.broken = err
	return 0, err
}

// Next takes a Snapshot and reads only bytes in [offset, snap.Size), stopping
// at the last complete ('\n'-terminated) line. A final line without a newline
// (a writer mid-crash; Open/Append repairs it) is left unconsumed and is not an
// error. Each new valid entry is passed to visit with its 1-based sequence
// number. It returns how many entries it visited; on a break the entries before
// it are visited and counted, then the sticky error is returned.
func (f *Follower) Next(visit func(seq int, e Entry)) (int, error) {
	if f.broken != nil {
		return 0, f.broken
	}
	file, snap, err := openSnapshot(f.filename)
	if err != nil {
		return 0, err // e.g. missing file: not sticky
	}
	defer file.Close()

	st, err := file.Stat()
	if err != nil {
		return 0, fmt.Errorf("stat audit log: %w", err)
	}
	if f.id == nil {
		f.id = st
	} else if !os.SameFile(f.id, st) {
		return f.fail(fmt.Errorf("%w (different file)", ErrLogReplaced))
	}
	if snap.Size < f.offset {
		return f.fail(fmt.Errorf("%w: size %d is below read offset %d", ErrLogShrank, snap.Size, f.offset))
	}

	// Re-read the last consumed entry: a rewrite in place shows up even when
	// nothing was appended.
	if f.count > 0 {
		line := make([]byte, f.lastEnd-f.lastStart)
		if _, err := file.ReadAt(line, f.lastStart); err != nil {
			return f.fail(fmt.Errorf("audit log last entry %d unreadable: %w", f.count, err))
		}
		e, err := verifyLine(line, f.count, f.lastPrev)
		if err != nil {
			return f.fail(fmt.Errorf("audit log rewritten in place: %w", err))
		}
		if e.Hash != f.last {
			return f.fail(fmt.Errorf("audit log rewritten in place: entry %d hash changed", f.count))
		}
	}

	// Read the bounded section without the lock: see Snapshot.
	br := bufio.NewReaderSize(io.NewSectionReader(file, f.offset, snap.Size-f.offset), 64*1024)
	pos := f.offset
	visited := 0
	for {
		raw, complete, err := readLine(br)
		if err != nil {
			return visited, f.failN(err)
		}
		if !complete { // EOF, possibly with a torn partial line: leave it
			return visited, nil
		}
		lineStart := pos
		pos += int64(len(raw)) + 1
		line := bytes.TrimSuffix(raw, []byte("\r"))
		if len(line) == 0 {
			f.offset = pos
			continue
		}
		e, err := verifyLine(line, f.count+1, f.last)
		if err != nil {
			return visited, f.failN(err)
		}
		f.count++
		f.lastPrev = f.last
		f.last = e.Hash
		f.lastStart, f.lastEnd = lineStart, lineStart+int64(len(line))
		f.offset = pos
		visited++
		if visit != nil {
			visit(f.count, e)
		}
	}
}

// failN marks the follower broken and returns err (for paths that already
// know how many entries they visited).
func (f *Follower) failN(err error) error {
	f.broken = err
	return err
}

// readLine returns the next line without its '\n'. complete is false at EOF
// (any bytes read are a partial line and are discarded). A line longer than
// maxLine is an error.
func readLine(br *bufio.Reader) (line []byte, complete bool, err error) {
	var buf []byte
	for {
		chunk, rerr := br.ReadSlice('\n')
		buf = append(buf, chunk...)
		switch {
		case rerr == nil:
			return buf[:len(buf)-1], true, nil
		case rerr == bufio.ErrBufferFull:
			if len(buf) > maxLine {
				return nil, false, fmt.Errorf("read audit log: line longer than %d bytes", maxLine)
			}
		case rerr == io.EOF:
			if len(buf) > maxLine {
				return nil, false, fmt.Errorf("read audit log: line longer than %d bytes", maxLine)
			}
			return nil, false, nil
		default:
			return nil, false, fmt.Errorf("read audit log: %w", rerr)
		}
	}
}
