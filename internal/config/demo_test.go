package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// demoCfg builds a valid demo config with data_dir at dir/data.
func demoCfg(t *testing.T) (*Config, string) {
	t.Helper()
	dir := t.TempDir()
	c := Default()
	c.DataDir = filepath.Join(dir, "data")
	c.AdminListen = ""
	c.Demo.Enabled = true
	c.Demo.PublicURL = "https://demo.example.com"
	c.Repos = map[string]Repo{"d": {URL: filepath.Join(c.DataDir, "demo", "d.git"), Demo: true}}
	return c, dir
}

func TestDemoValidConfigLoadsWithDefaults(t *testing.T) {
	dir := t.TempDir()
	y := "data_dir: " + filepath.Join(dir, "data") + "\nadmin_listen: \"\"\n" +
		"demo:\n  enabled: true\n  public_url: https://demo.example.com/\n" +
		"repos:\n  d:\n    url: file://" + filepath.Join(dir, "data", "demo", "d.git") + "\n    demo: true\n"
	p := filepath.Join(dir, "g.yaml")
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	d := c.Demo
	if d.ResetInterval != 6*time.Hour || d.ResetWait != 10*time.Minute {
		t.Errorf("reset defaults = %v %v", d.ResetInterval, d.ResetWait)
	}
	want := DemoCaps{MaxPushBytes: 5 << 20, PushesPerIPPerMinute: 6, PushBurst: 3,
		DecisionsPerIPPerMinute: 10, MaxHeldPushes: 50, MaxUpstreamRefs: 200,
		FeedMaxStreams: 100, FeedStreamsPerIP: 3,
		TamperPerIPPerMinute: 10, TamperMaxLogBytes: 2097152}
	if d.Caps != want {
		t.Errorf("caps = %+v, want %+v", d.Caps, want)
	}
	if got := c.DemoRepos(); len(got) != 1 || got[0] != "d" {
		t.Errorf("DemoRepos = %v", got)
	}
	if !c.IsDemoRepo("d") || c.IsDemoRepo("x") {
		t.Error("IsDemoRepo wrong")
	}
	if c.DemoDir() != filepath.Join(c.DataDir, "demo") {
		t.Errorf("DemoDir = %s", c.DemoDir())
	}
}

func TestDefaultsAreNotDemo(t *testing.T) {
	c := Default()
	if c.Demo.Enabled {
		t.Error("demo enabled by default")
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Repos = map[string]Repo{"a": {URL: "x", Demo: true}}
	c.Demo.Enabled = false
	if c.IsDemoRepo("a") {
		t.Error("IsDemoRepo true while demo disabled")
	}
}

func TestDemoRefusals(t *testing.T) {
	tests := []struct {
		name string
		mod  func(c *Config, dir string)
		want string
	}{
		{"https upstream", func(c *Config, _ string) { c.Repos["d"] = Repo{URL: "https://github.com/a/b.git", Demo: true} }, "local path"},
		{"ssh url", func(c *Config, _ string) { c.Repos["d"] = Repo{URL: "ssh://git@host/a/b", Demo: true} }, "local path"},
		{"scp style", func(c *Config, _ string) { c.Repos["d"] = Repo{URL: "git@host:a/b.git", Demo: true} }, "scp-style"},
		{"non demo repo also checked", func(c *Config, _ string) {
			c.Repos["other"] = Repo{URL: "git@github.com:a/b.git"}
		}, `repo "other"`},
		{"relative escape", func(c *Config, _ string) { c.Repos["d"] = Repo{URL: "../../etc/x.git", Demo: true} }, "strictly inside"},
		{"abs escape via dotdot", func(c *Config, _ string) {
			c.Repos["d"] = Repo{URL: filepath.Join(c.DataDir, "..", "x.git"), Demo: true}
		}, "strictly inside"},
		{"equal to data_dir", func(c *Config, _ string) { c.Repos["d"] = Repo{URL: c.DataDir, Demo: true} }, "strictly inside"},
		{"verify github", func(c *Config, _ string) { c.Scan.Verify.GitHub.Enabled = true }, "scan.verify.github.enabled must be false"},
		{"verify slack", func(c *Config, _ string) { c.Scan.Verify.Slack.Enabled = true }, "scan.verify.slack.enabled must be false"},
		{"verify aws", func(c *Config, _ string) { c.Scan.Verify.AWS.Enabled = true }, "scan.verify.aws.enabled must be false"},
		{"admin all interfaces", func(c *Config, _ string) { c.AdminListen = "0.0.0.0:9090" }, "admin_listen"},
		{"admin empty host", func(c *Config, _ string) { c.AdminListen = ":9090" }, "admin_listen"},
		{"no demo repo", func(c *Config, _ string) {
			r := c.Repos["d"]
			r.Demo = false
			c.Repos["d"] = r
		}, "at least one repo"},
		{"ssh key", func(c *Config, _ string) { c.Upstream.SSHKeyPath = "/k" }, "upstream.ssh_key_path"},
		{"known hosts", func(c *Config, _ string) { c.Upstream.KnownHostsPath = "/k" }, "known_hosts_path"},
		{"public_url missing", func(c *Config, _ string) { c.Demo.PublicURL = "" }, "public_url is required"},
		{"public_url http", func(c *Config, _ string) { c.Demo.PublicURL = "http://demo.example.com" }, "https"},
		{"public_url path", func(c *Config, _ string) { c.Demo.PublicURL = "https://demo.example.com/app" }, "public_url"},
		{"public_url query", func(c *Config, _ string) { c.Demo.PublicURL = "https://demo.example.com/?a=b" }, "public_url"},
		{"public_url userinfo", func(c *Config, _ string) { c.Demo.PublicURL = "https://u:p@demo.example.com" }, "public_url"},
		{"reset_interval short", func(c *Config, _ string) { c.Demo.ResetInterval = 30 * time.Second }, "reset_interval"},
		{"reset_wait zero", func(c *Config, _ string) { c.Demo.ResetWait = 0 }, "reset_wait"},
		{"cap zero push bytes", func(c *Config, _ string) { c.Demo.Caps.MaxPushBytes = 0 }, "caps"},
		{"cap zero rate", func(c *Config, _ string) { c.Demo.Caps.PushesPerIPPerMinute = 0 }, "caps"},
		{"cap zero burst", func(c *Config, _ string) { c.Demo.Caps.PushBurst = 0 }, "caps"},
		{"cap zero decisions", func(c *Config, _ string) { c.Demo.Caps.DecisionsPerIPPerMinute = 0 }, "caps"},
		{"cap zero held", func(c *Config, _ string) { c.Demo.Caps.MaxHeldPushes = 0 }, "caps"},
		{"cap zero refs", func(c *Config, _ string) { c.Demo.Caps.MaxUpstreamRefs = -1 }, "caps"},
		{"cap zero feed streams", func(c *Config, _ string) { c.Demo.Caps.FeedMaxStreams = 0 }, "caps"},
		{"cap negative feed per ip", func(c *Config, _ string) { c.Demo.Caps.FeedStreamsPerIP = -1 }, "caps"},
		{"feed per ip over max", func(c *Config, _ string) {
			c.Demo.Caps.FeedMaxStreams = 2
			c.Demo.Caps.FeedStreamsPerIP = 3
		}, "feed_streams_per_ip 3 exceeds demo.caps.feed_max_streams 2"},
		{"cap zero tamper rate", func(c *Config, _ string) { c.Demo.Caps.TamperPerIPPerMinute = 0 }, "every demo.caps value must be greater than zero"},
		{"cap negative tamper rate", func(c *Config, _ string) { c.Demo.Caps.TamperPerIPPerMinute = -3 }, "caps"},
		{"cap zero tamper bytes", func(c *Config, _ string) { c.Demo.Caps.TamperMaxLogBytes = 0 }, "every demo.caps value must be greater than zero"},
		{"tamper bytes below 64KiB", func(c *Config, _ string) { c.Demo.Caps.TamperMaxLogBytes = 65535 },
			"demo: demo.caps.tamper_max_log_bytes 65535 must be between 65536 and 4194304"},
		{"tamper bytes above 4MiB", func(c *Config, _ string) { c.Demo.Caps.TamperMaxLogBytes = 4194305 },
			"demo: demo.caps.tamper_max_log_bytes 4194305 must be between 65536 and 4194304"},
		{"cap over 100MiB", func(c *Config, _ string) { c.Demo.Caps.MaxPushBytes = 100<<20 + 1 }, "100 MiB"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, dir := demoCfg(t)
			tt.mod(c, dir)
			err := c.Validate()
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to mention %q", err, tt.want)
			}
			if tt.name != "relative escape" && !strings.Contains(err.Error(), "demo") {
				t.Errorf("err = %v, want demo prefix", err)
			}
		})
	}
}

func TestDemoAccepts(t *testing.T) {
	for name, mod := range map[string]func(c *Config){
		"valid":      func(c *Config) {},
		"loopback":   func(c *Config) { c.AdminListen = "127.0.0.1:9090" },
		"cap 100MiB": func(c *Config) { c.Demo.Caps.MaxPushBytes = 100 << 20 },
		"feed per ip equals max": func(c *Config) {
			c.Demo.Caps.FeedMaxStreams = 4
			c.Demo.Caps.FeedStreamsPerIP = 4
		},
		"tamper bytes at the lower bound": func(c *Config) { c.Demo.Caps.TamperMaxLogBytes = 65536 },
		"tamper bytes at the upper bound": func(c *Config) { c.Demo.Caps.TamperMaxLogBytes = 4194304 },
		"trailing slash":                  func(c *Config) { c.Demo.PublicURL = "https://demo.example.com:8443/" },
		"file url":                        func(c *Config) { c.Repos["d"] = Repo{URL: "file://" + c.Repos["d"].URL, Demo: true} },
	} {
		c, _ := demoCfg(t)
		mod(c)
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDemoRelativePathInsideDataDir(t *testing.T) {
	c := Default()
	c.DataDir = "./data"
	c.AdminListen = ""
	c.Demo.Enabled = true
	c.Demo.PublicURL = "https://demo.example.com"
	c.Repos = map[string]Repo{"d": {URL: "data/demo/d.git", Demo: true}}
	if err := c.Validate(); err != nil {
		t.Errorf("relative path inside data_dir rejected: %v", err)
	}
}

func TestDemoRepoRequiresDemoEnabled(t *testing.T) {
	c := Default()
	c.Repos = map[string]Repo{"a": {URL: "git@github.com:a/b.git", Demo: true}}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "repos.a.demo requires demo.enabled") {
		t.Errorf("err = %v", err)
	}
}

func TestNormalModeIgnoresDemoRails(t *testing.T) {
	c := Default()
	c.Scan.Verify.GitHub.Enabled = true
	c.AdminListen = "0.0.0.0:9090"
	c.Upstream.SSHKeyPath = "/k"
	c.Repos = map[string]Repo{"a": {URL: "git@github.com:a/b.git"}}
	if err := c.Validate(); err != nil {
		t.Errorf("normal mode affected by demo rails: %v", err)
	}
}

func TestIsLoopbackListen(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:9090": true, "[::1]:9090": true, "localhost:9090": true,
		":9090": false, "0.0.0.0:9090": false, "[::]:9090": false, "": false, "garbage": false,
		"10.0.0.5:9090": false,
	} {
		if got := IsLoopbackListen(addr); got != want {
			t.Errorf("IsLoopbackListen(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestDefaultConfigValidates(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestDemoFeedCapsExplicitValuesLoad(t *testing.T) {
	dir := t.TempDir()
	y := "data_dir: " + filepath.Join(dir, "data") + "\nadmin_listen: \"\"\n" +
		"demo:\n  enabled: true\n  public_url: https://demo.example.com\n  caps:\n    feed_max_streams: 7\n    feed_streams_per_ip: 2\n" +
		"repos:\n  d:\n    url: " + filepath.Join(dir, "data", "demo", "d.git") + "\n    demo: true\n"
	p := filepath.Join(dir, "g.yaml")
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Demo.Caps.FeedMaxStreams != 7 || c.Demo.Caps.FeedStreamsPerIP != 2 {
		t.Errorf("feed caps = %d/%d, want 7/2", c.Demo.Caps.FeedMaxStreams, c.Demo.Caps.FeedStreamsPerIP)
	}
	if c.Demo.Caps.MaxHeldPushes != 50 {
		t.Errorf("other caps lost their defaults: %+v", c.Demo.Caps)
	}
}

func TestDemoTamperCapsExplicitValuesLoad(t *testing.T) {
	dir := t.TempDir()
	y := "data_dir: " + filepath.Join(dir, "data") + "\nadmin_listen: \"\"\n" +
		"demo:\n  enabled: true\n  public_url: https://demo.example.com\n  caps:\n    tamper_per_ip_per_minute: 4\n    tamper_max_log_bytes: 131072\n" +
		"repos:\n  d:\n    url: " + filepath.Join(dir, "data", "demo", "d.git") + "\n    demo: true\n"
	p := filepath.Join(dir, "g.yaml")
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Demo.Caps.TamperPerIPPerMinute != 4 || c.Demo.Caps.TamperMaxLogBytes != 131072 {
		t.Errorf("tamper caps = %d/%d, want 4/131072", c.Demo.Caps.TamperPerIPPerMinute, c.Demo.Caps.TamperMaxLogBytes)
	}
	// A value out of range is refused at load time with the documented error.
	bad := strings.Replace(y, "131072", "1000", 1)
	if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "demo.caps.tamper_max_log_bytes 1000 must be between 65536 and 4194304") {
		t.Errorf("Load with 1000 = %v", err)
	}
}
