package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestForwardTimeoutDefaultsAndOverrides(t *testing.T) {
	load := func(upstream string) (*Config, error) {
		path := filepath.Join(t.TempDir(), "gateway.yaml")
		if err := os.WriteFile(path, []byte(upstream), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}

	cfg, err := load("listen: 127.0.0.1:8080\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Upstream.ForwardTimeout != 2*time.Minute {
		t.Errorf("default forward_timeout = %v, want 2m", cfg.Upstream.ForwardTimeout)
	}

	cfg, err = load("upstream:\n  forward_timeout: 45s\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Upstream.ForwardTimeout != 45*time.Second {
		t.Errorf("forward_timeout = %v, want 45s", cfg.Upstream.ForwardTimeout)
	}

	if _, err := load("upstream:\n  forward_timeout: 0s\n"); err == nil ||
		!strings.Contains(err.Error(), "forward_timeout") {
		t.Errorf("zero forward_timeout error = %v, want it rejected", err)
	}
}

func TestWarnings(t *testing.T) {
	const want = "upstream.known_hosts_path is empty"

	tests := []struct {
		name       string
		sshKey     string
		knownHosts string
		wantWarn   bool
	}{
		{name: "key set, known_hosts empty", sshKey: "/etc/gateway/deploy_key", wantWarn: true},
		{name: "both set", sshKey: "/etc/gateway/deploy_key", knownHosts: "/etc/gateway/known_hosts"},
		{name: "neither set", wantWarn: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Default()
			cfg.Upstream.SSHKeyPath = tt.sshKey
			cfg.Upstream.KnownHostsPath = tt.knownHosts

			got := cfg.Warnings()
			if !tt.wantWarn {
				if len(got) != 0 {
					t.Errorf("Warnings() = %q, want none", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("Warnings() = %q, want exactly one", got)
			}
			if !strings.Contains(got[0], want) {
				t.Errorf("warning = %q, want it to mention %q", got[0], want)
			}
		})
	}
}

func TestForwardRetrySettings(t *testing.T) {
	cfg := Default()
	if cfg.Upstream.ForwardMaxAttempts != 20 || cfg.Upstream.ForwardRetryInterval != 30*time.Second {
		t.Errorf("defaults = %d attempts, %v interval; want 20, 30s",
			cfg.Upstream.ForwardMaxAttempts, cfg.Upstream.ForwardRetryInterval)
	}

	cfg.Upstream.ForwardMaxAttempts = 0
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "forward_max_attempts") {
		t.Errorf("zero forward_max_attempts error = %v, want it rejected", err)
	}
	cfg = Default()
	cfg.Upstream.ForwardRetryInterval = 0
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "forward_retry_interval") {
		t.Errorf("zero forward_retry_interval error = %v, want it rejected", err)
	}
}

func TestAuditAnchorInterval(t *testing.T) {
	load := func(yaml string) (*Config, error) {
		path := filepath.Join(t.TempDir(), "gateway.yaml")
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	cfg, err := load("listen: 127.0.0.1:8080\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Audit.AnchorInterval != 5*time.Minute {
		t.Fatalf("default: err=%v; want 5m", err)
	}
	cfg, err = load("audit:\n  anchor_interval: 0s\n")
	if err != nil || cfg.Audit.AnchorInterval != 0 {
		t.Fatalf("0 should disable anchoring: err=%v", err)
	}
	if _, err := load("audit:\n  anchor_interval: -1m\n"); err == nil ||
		!strings.Contains(err.Error(), "audit.anchor_interval") {
		t.Fatalf("negative interval: err = %v", err)
	}
}

func TestValidateRejectsCollidingRepoNames(t *testing.T) {
	cfg := Default()
	cfg.Repos = map[string]Repo{
		"acme/api": {URL: "git@example.com:acme/api.git"},
		"acme_api": {URL: "git@example.com:acme_api.git"},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate accepted colliding repo names")
	}
	want := `repos "acme/api" and "acme_api" would share the mirror directory "acme_api"; rename one`
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error = %q, want it to contain %q", err, want)
	}
}

func TestValidateRejectsGitSuffixRepoKey(t *testing.T) {
	cfg := Default()
	cfg.Repos = map[string]Repo{"acme/api.git": {URL: "git@example.com:acme/api.git"}}
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), ".git suffix") {
		t.Errorf("error = %v, want .git suffix rejection", err)
	}
}

func TestDashboardDefaultsAndValidation(t *testing.T) {
	cfg := Default()
	if !cfg.Dashboard.Enabled || cfg.Dashboard.AllowRemote ||
		cfg.Dashboard.SessionTTL != 8*time.Hour || cfg.Dashboard.Origin != "" {
		t.Errorf("unexpected dashboard defaults: %+v", cfg.Dashboard)
	}

	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{"defaults ok", func(*Config) {}, ""},
		{"https origin ok", func(c *Config) { c.Dashboard.Origin = "https://gw.example.com:8443" }, ""},
		{"http origin ok", func(c *Config) { c.Dashboard.Origin = "http://localhost:9090" }, ""},
		{"zero ttl", func(c *Config) { c.Dashboard.SessionTTL = 0 }, "session_ttl"},
		{"negative ttl", func(c *Config) { c.Dashboard.SessionTTL = -time.Hour }, "session_ttl"},
		{"origin without scheme", func(c *Config) { c.Dashboard.Origin = "gw.example.com" }, "dashboard.origin"},
		{"origin ftp", func(c *Config) { c.Dashboard.Origin = "ftp://gw.example.com" }, "dashboard.origin"},
		{"origin with path", func(c *Config) { c.Dashboard.Origin = "https://gw.example.com/dashboard" }, "dashboard.origin"},
		{"origin with trailing slash", func(c *Config) { c.Dashboard.Origin = "https://gw.example.com/" }, "dashboard.origin"},
		{"origin with userinfo", func(c *Config) { c.Dashboard.Origin = "https://u:p@gw.example.com" }, "dashboard.origin"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Default()
			tt.mutate(c)
			err := c.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Validate = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestServerDefaultsAndValidation(t *testing.T) {
	cfg := Default()
	if cfg.Server.ClientIPHeader != "CF-Connecting-IP" || len(cfg.Server.TrustedProxies) != 0 {
		t.Errorf("unexpected server defaults: %+v", cfg.Server)
	}

	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{"defaults ok", func(*Config) {}, ""},
		{"valid proxies", func(c *Config) { c.Server.TrustedProxies = []string{"127.0.0.1/32", "::1/128", "10.0.0.0/8"} }, ""},
		{"empty header ok", func(c *Config) { c.Server.ClientIPHeader = "" }, ""},
		{"bare ip", func(c *Config) { c.Server.TrustedProxies = []string{"10.0.0.5"} }, "server.trusted_proxies: "},
		{"host bits", func(c *Config) { c.Server.TrustedProxies = []string{"10.0.0.1/8"} }, "did you mean 10.0.0.0/8?"},
		{"zero prefix", func(c *Config) { c.Server.TrustedProxies = []string{"0.0.0.0/0"} }, "server.trusted_proxies: "},
		{"mapped prefix", func(c *Config) { c.Server.TrustedProxies = []string{"::ffff:10.0.0.0/104"} }, "server.trusted_proxies: "},
		{"empty entry", func(c *Config) { c.Server.TrustedProxies = []string{""} }, "server.trusted_proxies: "},
		{"bad header", func(c *Config) { c.Server.ClientIPHeader = "Bad Header" }, "server.client_ip_header: "},
		{"xff header", func(c *Config) { c.Server.ClientIPHeader = "x-forwarded-for" }, "server.client_ip_header: "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Default()
			tt.mutate(c)
			err := c.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Validate = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestLoadServerBlock(t *testing.T) {
	load := func(body string) (*Config, error) {
		path := filepath.Join(t.TempDir(), "gateway.yaml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	cfg, err := load("server:\n  trusted_proxies: [\"127.0.0.1/32\", \"fd00::/8\"]\n  client_ip_header: \"\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Server.TrustedProxies) != 2 || cfg.Server.ClientIPHeader != "" {
		t.Errorf("server = %+v", cfg.Server)
	}
	if _, err := load("server:\n  trusted_proxies: [\"0.0.0.0/0\"]\n"); err == nil ||
		!strings.Contains(err.Error(), "server.trusted_proxies: ") {
		t.Errorf("Load /0 error = %v", err)
	}
	if _, err := load("server:\n  client_ip_header: \"X Y\"\n"); err == nil ||
		!strings.Contains(err.Error(), "server.client_ip_header: ") {
		t.Errorf("Load bad header error = %v", err)
	}
}

func TestDashboardLoginLimitDefaults(t *testing.T) {
	got := Default().Dashboard.LoginLimit
	want := AuthLimitConfig{
		FreeAttempts: 5, BaseDelay: time.Second, MaxDelay: 15 * time.Minute,
		ForgetAfter: time.Hour, MaxTracked: 10000, GlobalPerMinute: 30,
	}
	if got != want {
		t.Errorf("login_limit defaults = %+v, want %+v", got, want)
	}
	if lc := got.Limiter(); lc.FreeAttempts != 5 || lc.MaxTracked != 10000 || lc.GlobalPerMinute != 30 ||
		lc.BaseDelay != time.Second || lc.MaxDelay != 15*time.Minute || lc.ForgetAfter != time.Hour {
		t.Errorf("Limiter() = %+v", lc)
	}
}

func TestDashboardLoginLimitYAMLOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	yml := "dashboard:\n  login_limit:\n    free_attempts: 2\n    base_delay: 5s\n    max_delay: 1m\n" +
		"    forget_after: 2m\n    max_tracked_ips: 50\n    global_failures_per_minute: 0\n"
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := AuthLimitConfig{FreeAttempts: 2, BaseDelay: 5 * time.Second, MaxDelay: time.Minute,
		ForgetAfter: 2 * time.Minute, MaxTracked: 50, GlobalPerMinute: 0}
	if cfg.Dashboard.LoginLimit != want {
		t.Errorf("login_limit = %+v, want %+v", cfg.Dashboard.LoginLimit, want)
	}
}

func TestDashboardLoginLimitInvalid(t *testing.T) {
	c := Default()
	c.Dashboard.LoginLimit.FreeAttempts = 0
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "dashboard.login_limit: free_attempts") {
		t.Errorf("Validate = %v, want dashboard.login_limit: free_attempts error", err)
	}
}

func TestGitAuthFailuresDefaults(t *testing.T) {
	got := Default().Limits.AuthFailures
	want := AuthLimitConfig{
		FreeAttempts: 20, BaseDelay: time.Second, MaxDelay: 15 * time.Minute,
		ForgetAfter: time.Hour, MaxTracked: 10000, GlobalPerMinute: 0,
	}
	if got != want {
		t.Errorf("limits.auth_failures defaults = %+v, want %+v", got, want)
	}
	if err := Default().Validate(); err != nil {
		t.Errorf("default config invalid: %v", err)
	}
}

func TestGitAuthFailuresYAMLOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	yml := "limits:\n  auth_failures:\n    free_attempts: 3\n    base_delay: 2s\n    max_delay: 2m\n" +
		"    forget_after: 10m\n    max_tracked_ips: 77\n    global_failures_per_minute: 9\n"
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := AuthLimitConfig{FreeAttempts: 3, BaseDelay: 2 * time.Second, MaxDelay: 2 * time.Minute,
		ForgetAfter: 10 * time.Minute, MaxTracked: 77, GlobalPerMinute: 9}
	if cfg.Limits.AuthFailures != want {
		t.Errorf("auth_failures = %+v, want %+v", cfg.Limits.AuthFailures, want)
	}
}

func TestGitAuthFailuresInvalid(t *testing.T) {
	c := Default()
	c.Limits.AuthFailures.FreeAttempts = 0
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "limits.auth_failures: free_attempts") {
		t.Errorf("Validate = %v, want limits.auth_failures: free_attempts error", err)
	}
}

func TestServerShutdownTimeout(t *testing.T) {
	if got := Default().Server.ShutdownTimeout; got != 30*time.Second {
		t.Errorf("default server.shutdown_timeout = %v, want 30s", got)
	}

	load := func(body string) (*Config, error) {
		path := filepath.Join(t.TempDir(), "gateway.yaml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}

	cfg, err := load("server:\n  shutdown_timeout: 90s\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.ShutdownTimeout != 90*time.Second {
		t.Errorf("parsed server.shutdown_timeout = %v, want 90s", cfg.Server.ShutdownTimeout)
	}
	// A server block that does not mention it keeps the default.
	cfg, err = load("server:\n  client_ip_header: \"\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.ShutdownTimeout != 30*time.Second {
		t.Errorf("unset server.shutdown_timeout = %v, want the 30s default", cfg.Server.ShutdownTimeout)
	}
	// Zero is allowed: cut off in-flight pushes at once.
	if cfg, err = load("server:\n  shutdown_timeout: 0s\n"); err != nil || cfg.Server.ShutdownTimeout != 0 {
		t.Errorf("shutdown_timeout 0s: cfg=%+v err=%v", cfg.Server, err)
	}

	const want = "server.shutdown_timeout must not be negative"
	if _, err := load("server:\n  shutdown_timeout: -1s\n"); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("Load negative = %v, want error containing %q", err, want)
	}
	c := Default()
	c.Server.ShutdownTimeout = -time.Nanosecond
	if err := c.Validate(); err == nil || err.Error() != want {
		t.Errorf("Validate negative = %v, want exactly %q", err, want)
	}
}
