package demo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
)

// shippedConfig loads deploy/demo/gateway.yaml with the container's /data
// moved into a temp dir, so the file as shipped is what gets validated.
func shippedConfig(t *testing.T) *config.Config {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "demo", "gateway.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(t.TempDir(), "data")
	text := string(b)
	if !strings.Contains(text, "data_dir: /data\n") || !strings.Contains(text, "url: /data/upstream/") {
		t.Fatal("deploy/demo/gateway.yaml no longer has the /data paths this test rewrites")
	}
	text = strings.ReplaceAll(text, "data_dir: /data\n", "data_dir: "+data+"\n")
	text = strings.ReplaceAll(text, "url: /data/", "url: "+data+"/")
	// The policy file lives outside data_dir in the container; Load does not
	// read it, so the path is left alone.
	p := filepath.Join(t.TempDir(), "gateway.yaml")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatalf("shipped demo config does not load: %v", err)
	}
	return cfg
}

func TestShippedDemoConfigPassesRails(t *testing.T) {
	cfg := shippedConfig(t)
	if !cfg.Demo.Enabled {
		t.Fatal("shipped config does not enable demo mode")
	}
	if got := cfg.DemoRepos(); len(got) != 1 || got[0] != "demo/playground" {
		t.Fatalf("demo repos = %v", got)
	}
	if err := CheckStartup(cfg); err != nil {
		t.Fatalf("CheckStartup on shipped config: %v", err)
	}
	if cfg.Scan.MaxPushBytes != cfg.Demo.Caps.MaxPushBytes {
		t.Errorf("scan.max_push_bytes %d != demo.caps.max_push_bytes %d", cfg.Scan.MaxPushBytes, cfg.Demo.Caps.MaxPushBytes)
	}
	if k := cfg.Demo.Caps; k.TamperPerIPPerMinute != 10 || k.TamperMaxLogBytes != 2<<20 {
		t.Errorf("shipped tamper caps = %d/%d, want 10/%d", k.TamperPerIPPerMinute, k.TamperMaxLogBytes, 2<<20)
	}
	if cfg.HoldExpiry > cfg.Demo.ResetInterval {
		t.Errorf("hold_expiry %v exceeds reset_interval %v", cfg.HoldExpiry, cfg.Demo.ResetInterval)
	}
	if cfg.Dashboard.AllowRemote {
		t.Error("dashboard.allow_remote must stay false")
	}
}

func TestShippedDemoPolicy(t *testing.T) {
	p, err := policy.Load(filepath.Join("..", "..", "deploy", "demo", "policy.yaml"))
	if err != nil {
		t.Fatalf("shipped demo policy does not load: %v", err)
	}
	secret := func(rule string, sev finding.Severity) finding.Finding {
		return finding.Finding{Scanner: "secrets", RuleID: rule, Severity: sev}
	}
	cases := []struct {
		name     string
		findings []finding.Finding
		scanErrs int
		want     policy.Verdict
	}{
		{"secret key blocks", []finding.Finding{secret("aws-secret-access-key", finding.SeverityCritical)}, 0, policy.Block},
		{"key id holds", []finding.Finding{secret("aws-access-key-id", finding.SeverityHigh)}, 0, policy.Hold},
		{"low severity secret holds", []finding.Finding{secret("generic-assigned-secret", finding.SeverityLow)}, 0, policy.Hold},
		{"both: strictest wins", []finding.Finding{
			secret("aws-access-key-id", finding.SeverityHigh),
			secret("aws-secret-access-key", finding.SeverityCritical),
		}, 0, policy.Block},
		{"clean releases", nil, 0, policy.Release},
		{"scanner failure blocks", nil, 1, policy.Block},
	}
	for _, c := range cases {
		if got := p.Evaluate(c.findings, c.scanErrs).Verdict; got != c.want {
			t.Errorf("%s: verdict = %q, want %q", c.name, got, c.want)
		}
	}
}
