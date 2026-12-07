// Package audit records one tamper-evident entry per verdict.
//
// Entries are written as JSON lines, each carrying the SHA-256 of the previous
// entry. Append-only is enforced by the format rather than by file
// permissions: removing or editing a past entry breaks the chain, and Verify
// reports where.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// GenesisHash starts the chain.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry is one recorded verdict.
type Entry struct {
	Time    time.Time `json:"time"`
	PushID  string    `json:"push_id"`
	Repo    string    `json:"repo"`
	Ref     string    `json:"ref"`
	OldRev  string    `json:"old_rev"`
	NewRev  string    `json:"new_rev"`
	Actor   string    `json:"actor"`
	Verdict string    `json:"verdict"`

	FindingCount  int      `json:"finding_count"`
	ScannerErrors int      `json:"scanner_errors"`
	Reasons       []string `json:"reasons,omitempty"`
	// Attempt numbers a forward attempt, starting at 1. Zero (omitted) for
	// verdict entries.
	Attempt int `json:"attempt,omitempty"`

	// PrevHash chains this entry to the one before it. Hash is the digest of
	// this entry with Hash itself blanked.
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

// Log appends entries to a file. Several Logs, in this or other processes,
// may append to the same file: Append takes an exclusive flock and chains from
// the tail on disk, not from a cached hash.
type Log struct {
	mu   sync.Mutex
	f    *os.File
	path string
	logr *slog.Logger
}

// Option configures Open.
type Option func(*Log)

// WithLogger sets where tail-repair warnings are written. The default is
// slog.Default().
func WithLogger(l *slog.Logger) Option {
	return func(a *Log) {
		if l != nil {
			a.logr = l
		}
	}
}

// Open opens or creates an audit log. Under the file lock it repairs a torn
// final line (see repairTail) and reads the tail entry, so any other
// corruption is reported up front.
func Open(filename string, opts ...Option) (*Log, error) {
	f, err := os.OpenFile(filename, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	l := &Log{f: f, path: filename, logr: slog.Default()}
	for _, o := range opts {
		o(l)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, fmt.Errorf("lock audit log: %w", err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	if _, err := l.tail(); err != nil {
		f.Close()
		return nil, err
	}
	return l, nil
}

// tail repairs a torn final line, then returns the tail hash. The caller must
// hold the file lock. Append uses it too, so a tail torn by another process
// is repaired exactly as Open would repair it rather than chained onto.
func (l *Log) tail() (string, error) {
	sidecar, torn, err := repairTail(l.f, l.path)
	if err != nil {
		return "", err
	}
	if sidecar != "" {
		l.logr.Warn("audit log ended in an incomplete line (crash during a write?); "+
			"moved it aside and truncated the log to the last complete entry",
			"log", l.path, "sidecar", sidecar, "torn_bytes", torn)
	}
	return tailHash(l.f)
}

// repairTail handles a crash mid-append. Append writes one line in a single
// write, so a crash can leave a final line with no trailing newline. That is
// the only damage a crash can cause, so it is the only damage repaired: the
// torn bytes are copied to "<path>.torn-<unix-ts>" (evidence is moved, never
// deleted), the log is truncated to the end of the last complete line and
// fsynced. The torn entry was never acknowledged (the fsync that precedes the
// verdict taking effect had not returned), so dropping it from the chain loses
// no recorded decision.
//
// A newline-terminated line that does not parse is not a crash artifact: it
// is corruption or tampering, and is left for tailHash and Verify to reject.
// The caller must hold the file lock.
func repairTail(f *os.File, path string) (sidecar string, torn int, err error) {
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return "", 0, fmt.Errorf("read audit log: %w", err)
	}
	if size == 0 {
		return "", 0, nil
	}
	last := make([]byte, 1)
	if _, err := f.ReadAt(last, size-1); err != nil {
		return "", 0, fmt.Errorf("read audit log: %w", err)
	}
	if last[0] == '\n' {
		return "", 0, nil
	}

	// Find the end of the last complete line, scanning backwards.
	start := int64(0)
	const chunk = 4096
	for off := size; off > 0 && start == 0; {
		n := int64(chunk)
		if n > off {
			n = off
		}
		off -= n
		part := make([]byte, n)
		if _, err := f.ReadAt(part, off); err != nil {
			return "", 0, fmt.Errorf("read audit log: %w", err)
		}
		if i := bytes.LastIndexByte(part, '\n'); i >= 0 {
			start = off + int64(i) + 1
		}
	}

	tornBytes := make([]byte, size-start)
	if _, err := f.ReadAt(tornBytes, start); err != nil {
		return "", 0, fmt.Errorf("read audit log: %w", err)
	}
	sidecar, err = writeSidecar(path, tornBytes)
	if err != nil {
		return "", 0, err
	}
	if err := f.Truncate(start); err != nil {
		return "", 0, fmt.Errorf("truncate torn audit tail: %w", err)
	}
	if err := f.Sync(); err != nil {
		return "", 0, fmt.Errorf("sync audit log: %w", err)
	}
	return sidecar, len(tornBytes), nil
}

// writeSidecar durably stores torn bytes in a new file next to the log. It
// never overwrites: a name clash (two repairs in one second) gets a counter.
func writeSidecar(path string, b []byte) (string, error) {
	base := path + ".torn-" + strconv.FormatInt(time.Now().Unix(), 10)
	for i := 0; ; i++ {
		name := base
		if i > 0 {
			name += "." + strconv.Itoa(i)
		}
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if os.IsExist(err) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("save torn audit tail: %w", err)
		}
		_, werr := f.Write(b)
		if werr == nil {
			werr = f.Sync()
		}
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return "", fmt.Errorf("save torn audit tail: %w", werr)
		}
		return name, nil
	}
}

// Append writes one entry, filling in PrevHash and Hash, and fsyncs so a
// verdict is durable before the push is forwarded or rejected. It holds an
// exclusive advisory lock (released on return) so concurrent writers never
// chain from a stale tail.
func (l *Log) Append(e Entry) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if err := syscall.Flock(int(l.f.Fd()), syscall.LOCK_EX); err != nil {
		return e, fmt.Errorf("lock audit log: %w", err)
	}
	defer syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)

	prev, err := l.tail()
	if err != nil {
		return e, err
	}
	e, line, err := seal(e, prev)
	if err != nil {
		return e, err
	}
	if _, err := l.f.Write(line); err != nil {
		return e, fmt.Errorf("write audit entry: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		return e, fmt.Errorf("sync audit log: %w", err)
	}
	return e, nil
}

// seal chains e from prev: it defaults a zero Time to now (UTC), sets PrevHash
// and Hash, and returns the entry with its encoded line (newline included).
// Append and RestartChain both use it so the encoding cannot drift.
func seal(e Entry, prev string) (Entry, []byte, error) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	e.PrevHash = prev
	e.Hash = ""
	e.Hash = hashEntry(e)
	line, err := json.Marshal(e)
	if err != nil {
		return e, nil, fmt.Errorf("marshal audit entry: %w", err)
	}
	return e, append(line, '\n'), nil
}

func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

// Snap is a consistent view of the log's end, taken under the file lock: the
// size in bytes and the modification time at that instant.
type Snap struct {
	Size    int64
	ModTime time.Time
}

// Snapshot reports the log's current end. Readers must use it (or Verify and
// Walk, which do) rather than read to EOF, because a writer may be mid-append.
//
// Writers hold an exclusive flock for the whole of an append, so Snapshot
// takes a shared flock on its own descriptor: it waits out any in-flight
// append (in this process or another; flock locks belong to the open file
// description) and then sees only whole appends. It stats and unlocks at once.
// Holding the lock while reading would stall every writer, and is unnecessary:
// the log is append-only, so the bytes below Size never change afterwards.
func Snapshot(filename string) (Snap, error) {
	f, snap, err := openSnapshot(filename)
	if err != nil {
		return Snap{}, err
	}
	f.Close()
	return snap, nil
}

// openSnapshot opens the log read-only and snapshots it under LOCK_SH.
func openSnapshot(filename string) (*os.File, Snap, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, Snap{}, fmt.Errorf("open audit log: %w", err)
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, Snap{}, fmt.Errorf("lock audit log: %w", err)
	}
	st, err := f.Stat()
	syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	if err != nil {
		f.Close()
		return nil, Snap{}, fmt.Errorf("stat audit log: %w", err)
	}
	return f, Snap{Size: st.Size(), ModTime: st.ModTime()}, nil
}

// Verify walks the chain and returns the number of valid entries, or an error
// naming the first entry that does not match. It verifies the log as of a
// Snapshot: appends that land during the walk are not read, so a half-written
// final line is never mistaken for corruption. A torn line that is already in
// the file when the snapshot is taken (a crashed writer's residue, which only
// Open/Append/Head repair) is still reported as an error.
func Verify(filename string) (int, error) {
	return walk(filename, nil)
}

// Walk is Verify that also hands every valid entry to visit (1-based
// position), in one pass. On a broken chain it returns the count and error
// Verify would, after visiting the entries before the break. It only reads.
func Walk(filename string, visit func(seq int, e Entry)) (int, error) {
	return walk(filename, visit)
}

// WalkSnapshot is Walk bounded to a Snapshot the caller already holds, so a
// cache keyed on snap describes exactly the bytes that were walked.
func WalkSnapshot(filename string, snap Snap, visit func(seq int, e Entry)) (int, error) {
	f, err := os.Open(filename)
	if err != nil {
		return 0, fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()
	return walkReader(io.NewSectionReader(f, 0, snap.Size), visit)
}

// walk is Verify, calling visit (if non-nil) with the 1-based position of
// each entry that passes. VerifyAnchors uses it to read hashes at anchored
// positions in the same single pass.
func walk(filename string, visit func(seq int, e Entry)) (int, error) {
	f, snap, err := openSnapshot(filename)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	// Bound the read to the snapshot, without the lock: see Snapshot.
	return walkReader(io.NewSectionReader(f, 0, snap.Size), visit)
}

func walkReader(r io.Reader, visit func(seq int, e Entry)) (int, error) {
	prev := GenesisHash
	n := 0
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), maxLine)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		e, err := verifyLine(sc.Bytes(), n+1, prev)
		if err != nil {
			return n, err
		}
		prev = e.Hash
		n++
		if visit != nil {
			visit(n, e)
		}
	}
	if err := sc.Err(); err != nil {
		return n, fmt.Errorf("read audit log: %w", err)
	}
	return n, nil
}

// maxLine is the longest line (without its newline) the readers accept.
const maxLine = 4 * 1024 * 1024

// verifyLine parses one non-empty log line as entry number seq and checks that
// it chains from prev and that its content hash matches. walkReader and
// Follower share it so both apply identical rules.
func verifyLine(line []byte, seq int, prev string) (Entry, error) {
	var e Entry
	if err := json.Unmarshal(line, &e); err != nil {
		return Entry{}, &ChainError{Seq: seq, Kind: ChainParse, Err: err}
	}
	if e.PrevHash != prev {
		return Entry{}, &ChainError{Seq: seq, PushID: e.PushID, Kind: ChainPrevHash, Stored: e.PrevHash, Recomputed: prev}
	}
	want := e.Hash
	e.Hash = ""
	if got := hashEntry(e); got != want {
		return Entry{}, &ChainError{Seq: seq, PushID: e.PushID, Kind: ChainContentHash, Stored: want, Recomputed: got}
	}
	e.Hash = want
	return e, nil
}

// ChainErrorKind says which check an entry failed.
type ChainErrorKind int

const (
	// ChainParse: the line is not a valid entry.
	ChainParse ChainErrorKind = iota + 1
	// ChainPrevHash: the entry's prev_hash is not the previous entry's hash.
	ChainPrevHash
	// ChainContentHash: the entry's contents do not match its stored hash.
	ChainContentHash
)

// ChainError is the structured form of a chain failure. Error returns the
// same text the verifier has always produced.
type ChainError struct {
	Seq int
	// PushID appears only in Error(); callers that show errors publicly must
	// not print it.
	PushID string
	Kind   ChainErrorKind
	// Stored is the entry's prev_hash (ChainPrevHash) or stored hash
	// (ChainContentHash).
	Stored string
	// Recomputed is the previous entry's verified hash, i.e. what prev_hash
	// must be (ChainPrevHash), or the SHA-256 of the entry's contents
	// (ChainContentHash).
	Recomputed string
	// Err is the JSON error (ChainParse only).
	Err error
}

func (c *ChainError) Error() string {
	switch c.Kind {
	case ChainParse:
		return fmt.Sprintf("entry %d: %v", c.Seq, c.Err)
	case ChainPrevHash:
		return fmt.Sprintf("entry %d (%s): chain broken, prev_hash=%s want %s", c.Seq, c.PushID, c.Stored, c.Recomputed)
	default:
		return fmt.Sprintf("entry %d (%s): content hash mismatch", c.Seq, c.PushID)
	}
}

// Unwrap returns the JSON error of a ChainParse failure.
func (c *ChainError) Unwrap() error { return c.Err }

// ErrTooLarge is returned (wrapped) by ReadSnapshot when the log exceeds max.
var ErrTooLarge = errors.New("audit log too large")

// ReadSnapshot returns a private copy of the log's bytes [0, Snap.Size) as of
// a locked snapshot. The copy is the caller's to read and modify; the log is
// never written, and no torn-tail repair runs. A log larger than max returns
// an error wrapping ErrTooLarge without reading it.
func ReadSnapshot(filename string, max int64) ([]byte, Snap, error) {
	f, snap, err := openSnapshot(filename)
	if err != nil {
		return nil, Snap{}, err
	}
	defer f.Close()
	if snap.Size > max {
		return nil, snap, fmt.Errorf("%w: %d bytes, max %d", ErrTooLarge, snap.Size, max)
	}
	b := make([]byte, snap.Size)
	if _, err := io.ReadFull(io.NewSectionReader(f, 0, snap.Size), b); err != nil {
		return nil, snap, fmt.Errorf("read audit log: %w", err)
	}
	return b, snap, nil
}

// WalkBytes is Walk over an in-memory copy of a log: the same walkReader.
func WalkBytes(b []byte, visit func(seq int, e Entry)) (int, error) {
	return walkReader(bytes.NewReader(b), visit)
}

// VerifyBytes is Verify over an in-memory copy of a log.
func VerifyBytes(b []byte) (int, error) { return WalkBytes(b, nil) }

func hashEntry(e Entry) string {
	b, err := json.Marshal(e)
	if err != nil {
		// Entry contains only marshalable types; a failure here is a bug.
		panic(fmt.Sprintf("audit: marshal entry for hashing: %v", err))
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// tailHash returns the hash of the last entry in f, or GenesisHash for an
// empty log. It reads backwards from the end, so cost does not grow with the
// log. A last line that is not a valid entry is an error.
func tailHash(f *os.File) (string, error) {
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return "", fmt.Errorf("read audit log: %w", err)
	}
	const chunk = 4096
	var buf []byte // the file's tail, from off to the end
	off := size
	for {
		trimmed := bytes.TrimRight(buf, "\r\n")
		if i := bytes.LastIndexByte(trimmed, '\n'); i >= 0 {
			buf = trimmed[i+1:]
			break
		}
		if off == 0 {
			buf = trimmed
			break
		}
		n := int64(chunk)
		if n > off {
			n = off
		}
		off -= n
		part := make([]byte, n)
		if _, err := f.ReadAt(part, off); err != nil {
			return "", fmt.Errorf("read audit log: %w", err)
		}
		buf = append(part, buf...)
	}
	if len(bytes.TrimSpace(buf)) == 0 {
		return GenesisHash, nil
	}
	var e Entry
	if err := json.Unmarshal(buf, &e); err != nil {
		return "", fmt.Errorf("corrupt audit log: %w", err)
	}
	return e.Hash, nil
}
