package demo

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
)

func cfgFor(t *testing.T, repoURL string) (*config.Config, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(dir, "data")
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg.Demo.Enabled = true
	cfg.Demo.PublicURL = "https://demo.example.com"
	cfg.Demo.ResetInterval = time.Hour
	cfg.AdminListen = ""
	cfg.Repos = map[string]config.Repo{"d": {URL: repoURL, Demo: true}}
	return cfg, dir
}

func bare(t *testing.T, path string) {
	t.Helper()
	if out, err := exec.Command("git", "init", "--bare", "--quiet", path).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
}

func TestCheckStartupDisabledIsNoop(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = filepath.Join(t.TempDir(), "nope")
	cfg.Repos = map[string]config.Repo{"d": {URL: "ssh://evil/x"}}
	if err := CheckStartup(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfg.DataDir); err == nil {
		t.Error("disabled CheckStartup touched the disk")
	}
}

func TestCheckStartupCreatesMissingBareRepo(t *testing.T) {
	cfg, _ := cfgFor(t, "")
	repo := filepath.Join(cfg.DataDir, "demo", "up", "d.git")
	cfg.Repos["d"] = config.Repo{URL: "file://" + repo, Demo: true}
	if err := CheckStartup(cfg); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("git", "-C", repo, "rev-parse", "--is-bare-repository").Output()
	if err != nil || strings.TrimSpace(string(out)) != "true" {
		t.Fatalf("repo not bare: %v %s", err, out)
	}
	if err := CheckStartup(cfg); err != nil {
		t.Errorf("second run: %v", err)
	}
}

func TestCheckStartupAcceptsExistingBareRepo(t *testing.T) {
	cfg, _ := cfgFor(t, "")
	repo := filepath.Join(cfg.DataDir, "d.git")
	bare(t, repo)
	cfg.Repos["d"] = config.Repo{URL: repo, Demo: true}
	if err := CheckStartup(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestCheckStartupRefusesSymlinkOutOfDataDir(t *testing.T) {
	cfg, dir := cfgFor(t, "")
	outside := filepath.Join(dir, "outside")
	bare(t, outside)
	link := filepath.Join(cfg.DataDir, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{link, filepath.Join(link, "sub")} {
		cfg.Repos["d"] = config.Repo{URL: u, Demo: true}
		err := CheckStartup(cfg)
		if err == nil || !strings.Contains(err.Error(), "outside data_dir") {
			t.Errorf("url %s: err = %v, want outside data_dir", u, err)
		}
	}
}

func TestCheckStartupRefusesNonBareAndFile(t *testing.T) {
	cfg, _ := cfgFor(t, "")
	work := filepath.Join(cfg.DataDir, "work")
	if out, err := exec.Command("git", "init", "--quiet", work).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	plain := filepath.Join(cfg.DataDir, "plain")
	if err := os.Mkdir(plain, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(cfg.DataDir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{work, plain, file} {
		cfg.Repos["d"] = config.Repo{URL: p, Demo: true}
		err := CheckStartup(cfg)
		if err == nil || !strings.Contains(err.Error(), `repo "d"`) {
			t.Errorf("%s: err = %v, want refusal naming the repo", p, err)
		}
	}
}
