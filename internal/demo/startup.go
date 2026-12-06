// Package demo implements the gateway's public demo mode.
package demo

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
)

// CheckStartup verifies on disk what Validate can only check lexically: that
// every repo path, once symlinks are resolved, is still strictly inside
// data_dir, and that each is (or can be created as) a bare git repository.
// It does nothing unless demo mode is enabled.
func CheckStartup(cfg *config.Config) error {
	if !cfg.Demo.Enabled {
		return nil
	}
	dataAbs, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("demo: data_dir: %w", err)
	}
	if err := os.MkdirAll(dataAbs, 0o700); err != nil {
		return fmt.Errorf("demo: data_dir: %w", err)
	}
	dataReal, err := filepath.EvalSymlinks(dataAbs)
	if err != nil {
		return fmt.Errorf("demo: data_dir: %w", err)
	}
	names := make([]string, 0, len(cfg.Repos))
	for n := range cfg.Repos {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		p, err := config.LocalRepoPath(cfg.Repos[name].URL)
		if err != nil {
			return fmt.Errorf("demo: repo %q: %w", name, err)
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return fmt.Errorf("demo: repo %q: %w", name, err)
		}
		real, err := resolvePrefix(abs)
		if err != nil {
			return fmt.Errorf("demo: repo %q: %w", name, err)
		}
		if !config.StrictlyInside(dataReal, real) {
			return fmt.Errorf("demo: repo %q: %s resolves to %s, outside data_dir %s", name, abs, real, dataReal)
		}
		fi, err := os.Stat(real)
		switch {
		case err == nil:
			if !fi.IsDir() {
				return fmt.Errorf("demo: repo %q: %s is not a directory", name, real)
			}
			out, err := exec.Command("git", "-C", real, "rev-parse", "--is-bare-repository").Output()
			if err != nil || strings.TrimSpace(string(out)) != "true" {
				return fmt.Errorf("demo: repo %q: %s is not a bare git repository", name, real)
			}
		case os.IsNotExist(err):
			if err := os.MkdirAll(filepath.Dir(real), 0o700); err != nil {
				return fmt.Errorf("demo: repo %q: %w", name, err)
			}
			if out, err := exec.Command("git", "init", "--bare", "--quiet", "--initial-branch=main", real).CombinedOutput(); err != nil {
				return fmt.Errorf("demo: repo %q: git init: %v: %s", name, err, strings.TrimSpace(string(out)))
			}
		default:
			return fmt.Errorf("demo: repo %q: %w", name, err)
		}
	}
	return nil
}

// resolvePrefix resolves symlinks in the deepest existing ancestor of p and
// re-appends the components that do not exist yet.
func resolvePrefix(p string) (string, error) {
	rest := ""
	cur := p
	for {
		if _, err := os.Lstat(cur); err == nil {
			real, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return "", err
			}
			return filepath.Join(real, rest), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("no existing ancestor of %s", p)
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}
