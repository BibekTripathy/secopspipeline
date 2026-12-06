package audit

import (
	"fmt"
	"io"
	"os"
	"syscall"
)

// RestartChain starts the log over: under the exclusive file lock it measures
// the verified prefix of the current contents, passes its entry count and head
// hash to first, truncates the file to nothing and writes the entry first
// returns as the new entry 1, chained from GenesisHash. The entry is built
// from the values measured under the lock, so it describes exactly the chain
// it replaced. A zero Time in it defaults to now (UTC).
//
// prevCount and prevHead describe the chain that was replaced (its verified
// prefix, with 0 and GenesisHash for an empty or missing log). A broken chain
// does not stop the restart: recovering from one is the point of a demo
// reset, so the verified prefix is reported and the rest is discarded.
//
// Truncating in place keeps the same inode, so a Log another process holds
// open stays usable: it appends with O_APPEND and chains from the tail on
// disk, which is now the returned entry.
func RestartChain(filename string, first func(prevCount int, prevHead string) Entry) (written Entry, prevCount int, prevHead string, err error) {
	f, err := os.OpenFile(filename, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return Entry{}, 0, "", fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		return Entry{}, 0, "", fmt.Errorf("lock audit log: %w", err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)

	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return Entry{}, 0, "", fmt.Errorf("read audit log: %w", err)
	}
	prevHead = GenesisHash
	// The error is deliberately ignored: a broken chain still yields its
	// verified prefix, and the reset replaces the whole file anyway.
	prevCount, _ = walkReader(io.NewSectionReader(f, 0, size), func(_ int, e Entry) { prevHead = e.Hash })

	written, line, err := seal(first(prevCount, prevHead), GenesisHash)
	if err != nil {
		return Entry{}, 0, "", err
	}
	if err := f.Truncate(0); err != nil {
		return Entry{}, 0, "", fmt.Errorf("truncate audit log: %w", err)
	}
	if _, err := f.WriteAt(line, 0); err != nil {
		return Entry{}, 0, "", fmt.Errorf("write audit entry: %w", err)
	}
	if err := f.Sync(); err != nil {
		return Entry{}, 0, "", fmt.Errorf("sync audit log: %w", err)
	}
	return written, prevCount, prevHead, nil
}
