package demo

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const epochFile = "epoch"

// ReadEpoch returns the current demo epoch, an opaque token that changes at
// every reset, or "" when none has been written yet.
func ReadEpoch(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, epochFile))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read demo epoch: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// newEpoch returns 16 random bytes, hex encoded.
func newEpoch() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("demo epoch: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// storeEpoch writes epoch atomically: a temp file in dir, fsynced, renamed.
func storeEpoch(dir, epoch string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("write demo epoch: %w", err)
	}
	f, err := os.CreateTemp(dir, epochFile+".tmp-")
	if err != nil {
		return fmt.Errorf("write demo epoch: %w", err)
	}
	name := f.Name()
	_, err = f.WriteString(epoch + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(name, filepath.Join(dir, epochFile))
	}
	if err != nil {
		os.Remove(name)
		return fmt.Errorf("write demo epoch: %w", err)
	}
	return nil
}

// writeEpoch picks a new epoch and stores it.
func writeEpoch(dir string) (string, error) {
	e, err := newEpoch()
	if err != nil {
		return "", err
	}
	return e, storeEpoch(dir, e)
}
