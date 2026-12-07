// Package config loads the gateway's configuration file.
package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/authlimit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
	"github.com/BibekTripathy/SecOpsPipeline/internal/quarantine"
	"github.com/BibekTripathy/SecOpsPipeline/internal/verify"
	"gopkg.in/yaml.v3"
)

// Config is the whole gateway configuration.
type Config struct {
	// Listen is the HTTP address developers push to.
	Listen string `yaml:"listen"`
	// DataDir holds the database, quarantine repos, audit log and reports.
	DataDir string `yaml:"data_dir"`
	// PolicyFile is the policy to evaluate. Empty uses the built-in default.
	PolicyFile string `yaml:"policy_file"`
	// BaselineFile lists findings accepted across all repositories.
	BaselineFile string `yaml:"baseline_file"`

	// AdminListen serves /metrics, /healthz and /readyz. It is separate
	// from the push listener so operational endpoints are not exposed on
	// the address developers reach. Empty disables them.
	AdminListen string `yaml:"admin_listen"`

	// HoldExpiry reclaims held pushes nobody reviews. Zero disables it.
	HoldExpiry time.Duration `yaml:"hold_expiry"`

	Scan     ScanConfig      `yaml:"scan"`
	Upstream UpstreamConfig  `yaml:"upstream"`
	Repos    map[string]Repo `yaml:"repos"`
	Limits   LimitsConfig    `yaml:"limits"`
	Log      LogConfig       `yaml:"log"`
	Audit    AuditConfig     `yaml:"audit"`

	Dashboard DashboardConfig `yaml:"dashboard"`

	Server ServerConfig `yaml:"server"`

	// Demo turns the gateway into a public try-to-leak-a-secret site. Off by
	// default; enabling it is refused unless the static safety rails in
	// validateDemo hold.
	Demo DemoConfig `yaml:"demo"`
}

// DemoConfig configures demo mode. Without Enabled none of it has any effect.
type DemoConfig struct {
	// Enabled switches demo mode on.
	Enabled bool `yaml:"enabled"`
	// PublicURL is the https origin visitors reach the demo at. Required when
	// enabled.
	PublicURL string `yaml:"public_url"`
	// ResetInterval is how often the demo is wiped and reseeded. At least
	// one minute when enabled.
	ResetInterval time.Duration `yaml:"reset_interval"`
	// ResetWait is how long a reset waits for in-flight pushes to finish
	// before it proceeds.
	ResetWait time.Duration `yaml:"reset_wait"`
	// Caps bounds what an anonymous visitor can consume.
	Caps DemoCaps `yaml:"caps"`
}

// DemoCaps are the abuse limits on an anonymous demo. When demo is enabled
// every one must be positive.
type DemoCaps struct {
	// MaxPushBytes caps one push. It must stay within Cloudflare's 100 MiB
	// request body limit, or the proxy rejects it before the gateway can.
	MaxPushBytes int64 `yaml:"max_push_bytes"`
	// PushesPerIPPerMinute is the sustained push rate per client address.
	PushesPerIPPerMinute int `yaml:"pushes_per_ip_per_minute"`
	// PushBurst is how many pushes one address may make back to back.
	PushBurst int `yaml:"push_burst"`
	// DecisionsPerIPPerMinute rate-limits approve/reject calls per address.
	DecisionsPerIPPerMinute int `yaml:"decisions_per_ip_per_minute"`
	// MaxHeldPushes bounds pushes waiting for a decision at once.
	MaxHeldPushes int `yaml:"max_held_pushes"`
	// MaxUpstreamRefs bounds refs in a demo upstream repo.
	MaxUpstreamRefs int `yaml:"max_upstream_refs"`
	// FeedMaxStreams bounds open live-feed (server-sent events) streams at
	// once, across all visitors.
	FeedMaxStreams int `yaml:"feed_max_streams"`
	// FeedStreamsPerIP bounds open live-feed streams per visitor. It must not
	// exceed FeedMaxStreams.
	FeedStreamsPerIP int `yaml:"feed_streams_per_ip"`
	// TamperPerIPPerMinute rate-limits POST /demo/audit/tamper per visitor.
	TamperPerIPPerMinute int `yaml:"tamper_per_ip_per_minute"`
	// TamperMaxLogBytes is the largest audit log the tamper page will copy
	// into memory. A larger log gets a plain message instead of a page. Each
	// request holds up to two copies, and four run at once.
	TamperMaxLogBytes int64 `yaml:"tamper_max_log_bytes"`
}

// Bounds of DemoCaps.TamperMaxLogBytes: 64 KiB, and 4 MiB (the audit
// reader's longest line).
const (
	minTamperLogBytes = 64 << 10
	maxTamperLogBytes = 4 << 20
)

// maxDemoPushBytes is Cloudflare's request body limit.
const maxDemoPushBytes = 100 << 20

// ServerConfig describes how clients reach the gateway when a reverse proxy
// (cloudflared, nginx, a load balancer) sits in front of it.
type ServerConfig struct {
	// TrustedProxies are CIDRs of reverse proxies whose forwarding headers
	// are believed. Headers are read only from a direct peer inside one of
	// these; from anyone else they are ignored. Empty trusts nothing, so
	// every request is attributed to its TCP peer. A /0 is refused because
	// it would let anyone spoof their address.
	TrustedProxies []string `yaml:"trusted_proxies"`
	// ClientIPHeader names a header holding exactly one client IP, set by
	// the trusted proxy (CF-Connecting-IP for Cloudflare). An empty string
	// means X-Forwarded-For only, which is always the fallback.
	ClientIPHeader string `yaml:"client_ip_header"`
	// ShutdownTimeout is how long `gateway serve` waits, after SIGTERM or
	// SIGINT, for pushes already in flight before it aborts their scans and
	// drops their connections. Zero does not wait at all. Whoever stops the
	// process (a container runtime's stop grace period, a systemd
	// TimeoutStopSec) must allow at least this plus a few seconds.
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
}

// DashboardConfig controls the reviewer web dashboard, served from the admin
// listener (never the git listener).
type DashboardConfig struct {
	// Enabled turns the dashboard on. It is still only mounted when the admin
	// listener is bound to loopback or AllowRemote is set.
	Enabled bool `yaml:"enabled"`
	// AllowRemote permits mounting on a non-loopback admin_listen. Off by
	// default: the dashboard accepts personal access tokens, so reaching it
	// over a network should be a deliberate choice, behind TLS.
	AllowRemote bool `yaml:"allow_remote"`
	// SessionTTL is how long a dashboard login lasts.
	SessionTTL time.Duration `yaml:"session_ttl"`
	// Origin is the public origin (scheme://host[:port]) browsers use to reach
	// the dashboard. Set it when a TLS-terminating reverse proxy sits in front,
	// so the same-origin check compares against what the browser sends rather
	// than the proxy's internal address. Empty means "the request's own".
	Origin string `yaml:"origin"`
	// LoginLimit rate-limits failed dashboard logins per client address, with
	// a global cap.
	LoginLimit AuthLimitConfig `yaml:"login_limit"`
}

// AuthLimitConfig tunes the failed-credential limiter (see package
// authlimit). It is reusable by every listener that checks credentials.
type AuthLimitConfig struct {
	// FreeAttempts is how many failures a client may make before backoff.
	FreeAttempts int `yaml:"free_attempts"`
	// BaseDelay is the first lockout; it doubles per further failure.
	BaseDelay time.Duration `yaml:"base_delay"`
	// MaxDelay caps one lockout.
	MaxDelay time.Duration `yaml:"max_delay"`
	// ForgetAfter is the idle time after which a client starts fresh.
	ForgetAfter time.Duration `yaml:"forget_after"`
	// MaxTracked bounds how many client addresses are remembered.
	MaxTracked int `yaml:"max_tracked_ips"`
	// GlobalPerMinute caps failures per minute across all clients; 0 disables.
	GlobalPerMinute int `yaml:"global_failures_per_minute"`
}

// Limiter converts the settings to an authlimit.Config.
func (a AuthLimitConfig) Limiter() authlimit.Config {
	return authlimit.Config{
		FreeAttempts:    a.FreeAttempts,
		BaseDelay:       a.BaseDelay,
		MaxDelay:        a.MaxDelay,
		ForgetAfter:     a.ForgetAfter,
		MaxTracked:      a.MaxTracked,
		GlobalPerMinute: a.GlobalPerMinute,
	}
}

// defaultAuthLimit is the default for dashboard.login_limit.
func defaultAuthLimit() AuthLimitConfig {
	return AuthLimitConfig{
		FreeAttempts:    5,
		BaseDelay:       time.Second,
		MaxDelay:        15 * time.Minute,
		ForgetAfter:     time.Hour,
		MaxTracked:      10000,
		GlobalPerMinute: 30,
	}
}

// defaultGitAuthLimit is the default for limits.auth_failures: generous,
// because one NAT address may front a whole team, and with no global cap.
func defaultGitAuthLimit() AuthLimitConfig {
	return AuthLimitConfig{
		FreeAttempts:    20,
		BaseDelay:       time.Second,
		MaxDelay:        15 * time.Minute,
		ForgetAfter:     time.Hour,
		MaxTracked:      10000,
		GlobalPerMinute: 0,
	}
}

// AuditConfig tunes the audit log.
type AuditConfig struct {
	// AnchorInterval is how often serve publishes the audit log's head
	// (entry count and hash) so `gateway audit -verify -anchors` can detect
	// tail truncation and full rewrites. Zero disables anchoring. A `sink`
	// setting will sit beside it when there is more than the log sink.
	AnchorInterval time.Duration `yaml:"anchor_interval"`
}

// LimitsConfig protects the gateway from being overwhelmed by pushes.
type LimitsConfig struct {
	// MaxConcurrentPushes caps receive-packs running at once across all
	// repositories. Extra pushes get 503 with Retry-After. Zero is unlimited.
	MaxConcurrentPushes int `yaml:"max_concurrent_pushes"`
	// PushesPerMinute is a per-user rate limit on receive-packs. Extra
	// pushes get 429 with Retry-After. Zero is unlimited.
	PushesPerMinute int `yaml:"pushes_per_minute"`
	// PushBurst is how many pushes a user may make back to back before the
	// rate limit applies. Zero means the same as PushesPerMinute.
	PushBurst int `yaml:"push_burst"`
	// AuthFailures rate-limits FAILED git credentials per client address,
	// with exponential backoff. Many developers can share one NAT address,
	// so the defaults are generous and the global cap is off.
	AuthFailures AuthLimitConfig `yaml:"auth_failures"`
}

// ScanConfig tunes the scanning stage.
type ScanConfig struct {
	// Workers caps concurrent scanner plugins. Zero runs all of them at once.
	Workers int `yaml:"workers"`
	// Timeout bounds the whole scan for one push.
	Timeout time.Duration `yaml:"timeout"`
	// MaxPushBytes rejects pushes larger than this before scanning. Zero is
	// unlimited.
	MaxPushBytes int64 `yaml:"max_push_bytes"`
	// Verify configures credential verification. Every provider is off by
	// default: enabling one SENDS THE MATCHED CREDENTIAL TO THAT PROVIDER.
	Verify VerifyConfig `yaml:"verify"`
	// LegacyVerifySecrets is the removed scan.verify_secrets switch. It is
	// only read to reject true with a pointer to the new settings; false is
	// accepted and ignored.
	LegacyVerifySecrets *bool `yaml:"verify_secrets"`
	// RequireSignedCommits reports every unsigned commit.
	RequireSignedCommits bool `yaml:"require_signed_commits"`
	// IaC enables Dockerfile, GitHub Actions, Terraform and Kubernetes
	// checks. It is local pattern matching, so it costs nothing extra.
	IaC bool `yaml:"iac"`

	// Dependencies enables the OSV-backed dependency scanner. It makes a
	// network call on any push that changes a manifest, so it is opt-in.
	Dependencies DepsConfig `yaml:"dependencies"`
}

// VerifyConfig controls credential verification (scan.verify).
type VerifyConfig struct {
	GitHub VerifyGitHub `yaml:"github"`
	Slack  VerifySlack  `yaml:"slack"`
	AWS    VerifyAWS    `yaml:"aws"`

	// Timeout bounds one provider call.
	Timeout time.Duration `yaml:"timeout"`
	// Rate is calls per second, shared by all providers and pushes.
	Rate float64 `yaml:"rate"`
	// Burst is how many calls may go out back to back.
	Burst int `yaml:"burst"`
	// MaxCallsPerPush caps provider calls for one push.
	MaxCallsPerPush int `yaml:"max_calls_per_push"`
	// PushBudget bounds all verification for one push.
	PushBudget time.Duration `yaml:"push_budget"`
	// CacheTTL is how long a definitive answer is remembered (in memory).
	CacheTTL time.Duration `yaml:"cache_ttl"`
	// CacheEntries bounds the answer cache.
	CacheEntries int `yaml:"cache_entries"`
}

// VerifyGitHub verifies github-token findings with GET /user.
type VerifyGitHub struct {
	Enabled bool   `yaml:"enabled"`
	APIURL  string `yaml:"api_url"`
}

// VerifySlack verifies slack-token findings with auth.test.
type VerifySlack struct {
	Enabled bool   `yaml:"enabled"`
	APIURL  string `yaml:"api_url"`
}

// VerifyAWS verifies aws-access-key-id findings, with their secret key, with
// sts:GetCallerIdentity.
type VerifyAWS struct {
	Enabled bool   `yaml:"enabled"`
	STSURL  string `yaml:"sts_url"`
	Region  string `yaml:"region"`
}

// DepsConfig controls the dependency scanner.
type DepsConfig struct {
	Enabled bool `yaml:"enabled"`
	// Endpoint overrides the OSV API, for a mirror or an air-gapped
	// deployment. Empty uses the public API.
	Endpoint string `yaml:"endpoint"`
	// Timeout bounds the database query. It sits in the push path, so a
	// developer waiting on an unreachable database is worse than a failed
	// scan that fail_closed can act on.
	Timeout time.Duration `yaml:"timeout"`
	// CacheTTL is how long a fetched advisory is trusted. Advisories do
	// get revised, so this is a day rather than forever.
	CacheTTL time.Duration `yaml:"cache_ttl"`
}

// UpstreamConfig holds the credentials the gateway forwards with.
type UpstreamConfig struct {
	SSHKeyPath     string `yaml:"ssh_key_path"`
	KnownHostsPath string `yaml:"known_hosts_path"`
	// ForwardTimeout bounds one attempt to push a released push upstream.
	// Forwarding runs detached from the developer's connection, so this is
	// the only thing that stops a hung remote holding it open forever.
	ForwardTimeout time.Duration `yaml:"forward_timeout"`
	// ForwardMaxAttempts is how many times a released push is sent upstream
	// before it is marked dead and left for an operator.
	ForwardMaxAttempts int `yaml:"forward_max_attempts"`
	// ForwardRetryInterval is how often the background retrier looks for
	// pushes whose next attempt is due.
	ForwardRetryInterval time.Duration `yaml:"forward_retry_interval"`
	// FetchTimeout bounds one refresh of a repo's upstream mirror. The
	// refresh holds that repo's mirror lock, so a hung upstream would
	// otherwise stall every push to the repo.
	FetchTimeout time.Duration `yaml:"fetch_timeout"`
	// FetchMinInterval is the minimum time between two refreshes of one
	// mirror. Zero refreshes on every push.
	FetchMinInterval time.Duration `yaml:"fetch_min_interval"`
}

// Repo maps a gateway repository name to its real remote.
type Repo struct {
	// URL is the upstream the gateway forwards released pushes to.
	URL string `yaml:"url"`
	// PolicyFile overrides the global policy for this repo.
	PolicyFile string `yaml:"policy_file"`
	// BaselineFile overrides the global baseline for this repo.
	BaselineFile string `yaml:"baseline_file"`
	// Demo marks a repository visitors may push to in demo mode. It requires
	// demo.enabled.
	Demo bool `yaml:"demo"`
}

type LogConfig struct {
	// Level is debug, info, warn or error.
	Level string `yaml:"level"`
	// Format is text or json.
	Format string `yaml:"format"`
}

// Default returns a runnable local configuration.
func Default() *Config {
	return &Config{
		Listen:      "127.0.0.1:8080",
		AdminListen: "127.0.0.1:9090",
		DataDir:     "./data",
		HoldExpiry:  7 * 24 * time.Hour,
		Scan: ScanConfig{
			Workers:      4,
			Timeout:      5 * time.Minute,
			MaxPushBytes: 512 << 20,
			IaC:          true,
			Verify: VerifyConfig{
				GitHub:          VerifyGitHub{APIURL: "https://api.github.com"},
				Slack:           VerifySlack{APIURL: "https://slack.com/api"},
				AWS:             VerifyAWS{STSURL: "https://sts.amazonaws.com", Region: "us-east-1"},
				Timeout:         5 * time.Second,
				Rate:            2,
				Burst:           5,
				MaxCallsPerPush: 20,
				PushBudget:      10 * time.Second,
				CacheTTL:        time.Hour,
				CacheEntries:    10000,
			},
		},
		Upstream: UpstreamConfig{
			ForwardTimeout:       2 * time.Minute,
			ForwardMaxAttempts:   20,
			ForwardRetryInterval: 30 * time.Second,
			FetchTimeout:         30 * time.Second,
			FetchMinInterval:     10 * time.Second,
		},
		Repos: map[string]Repo{},
		Log:   LogConfig{Level: "info", Format: "text"},
		Audit: AuditConfig{AnchorInterval: 5 * time.Minute},
		Dashboard: DashboardConfig{
			Enabled:    true,
			SessionTTL: 8 * time.Hour,
			LoginLimit: defaultAuthLimit(),
		},
		Server: ServerConfig{ClientIPHeader: "CF-Connecting-IP", ShutdownTimeout: 30 * time.Second},
		Limits: LimitsConfig{AuthFailures: defaultGitAuthLimit()},
		Demo: DemoConfig{
			ResetInterval: 6 * time.Hour,
			ResetWait:     10 * time.Minute,
			Caps: DemoCaps{
				MaxPushBytes:            5 << 20,
				PushesPerIPPerMinute:    6,
				PushBurst:               3,
				DecisionsPerIPPerMinute: 10,
				MaxHeldPushes:           50,
				MaxUpstreamRefs:         200,
				FeedMaxStreams:          100,
				FeedStreamsPerIP:        3,
				TamperPerIPPerMinute:    10,
				TamperMaxLogBytes:       2 << 20,
			},
		},
	}
}

// Load reads a config file over the defaults.
func Load(filename string) (*Config, error) {
	cfg := Default()

	b, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", filename, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", filename, err)
	}
	return cfg, nil
}

// Validate rejects a configuration the gateway cannot run with. Everything
// checkable must fail here, at startup, rather than on someone's push.
func (c *Config) Validate() error {
	if c.Listen == "" {
		return fmt.Errorf("listen is required")
	}
	if c.DataDir == "" {
		return fmt.Errorf("data_dir is required")
	}
	if c.Scan.Workers < 0 {
		return fmt.Errorf("scan.workers must not be negative")
	}
	if c.Scan.Timeout < 0 {
		return fmt.Errorf("scan.timeout must not be negative")
	}
	if c.Scan.Dependencies.Timeout < 0 {
		return fmt.Errorf("scan.dependencies.timeout must not be negative")
	}
	if err := c.Scan.validateVerify(); err != nil {
		return err
	}
	if c.Upstream.ForwardTimeout <= 0 {
		return fmt.Errorf("upstream.forward_timeout must be positive")
	}
	if c.Upstream.ForwardMaxAttempts < 1 {
		return fmt.Errorf("upstream.forward_max_attempts must be at least 1")
	}
	if c.Upstream.ForwardRetryInterval <= 0 {
		return fmt.Errorf("upstream.forward_retry_interval must be positive")
	}
	if c.Upstream.FetchTimeout <= 0 {
		return fmt.Errorf("upstream.fetch_timeout must be positive")
	}
	if c.Upstream.FetchMinInterval < 0 {
		return fmt.Errorf("upstream.fetch_min_interval must not be negative")
	}
	if c.Limits.MaxConcurrentPushes < 0 {
		return fmt.Errorf("limits.max_concurrent_pushes must not be negative")
	}
	if c.Limits.PushesPerMinute < 0 || c.Limits.PushBurst < 0 {
		return fmt.Errorf("limits.pushes_per_minute and limits.push_burst must not be negative")
	}
	if err := c.Limits.AuthFailures.Limiter().Validate(); err != nil {
		return fmt.Errorf("limits.auth_failures: %w", err)
	}
	if c.Audit.AnchorInterval < 0 {
		return fmt.Errorf("audit.anchor_interval must not be negative")
	}
	if c.HoldExpiry < 0 {
		return fmt.Errorf("hold_expiry must not be negative")
	}
	if c.AdminListen != "" && c.AdminListen == c.Listen {
		return fmt.Errorf("admin_listen must differ from listen, or /metrics is exposed to anyone who can push")
	}
	if c.Dashboard.SessionTTL <= 0 {
		return fmt.Errorf("dashboard.session_ttl must be positive")
	}
	if err := c.Dashboard.LoginLimit.Limiter().Validate(); err != nil {
		return fmt.Errorf("dashboard.login_limit: %w", err)
	}
	if err := validateOrigin(c.Dashboard.Origin); err != nil {
		return fmt.Errorf("dashboard.origin: %w", err)
	}
	if _, err := clientip.ParseTrusted(c.Server.TrustedProxies); err != nil {
		return fmt.Errorf("server.trusted_proxies: %w", err)
	}
	if err := clientip.ValidateHeader(c.Server.ClientIPHeader); err != nil {
		return fmt.Errorf("server.client_ip_header: %w", err)
	}
	if c.Server.ShutdownTimeout < 0 {
		return fmt.Errorf("server.shutdown_timeout must not be negative")
	}
	names := make([]string, 0, len(c.Repos))
	for name := range c.Repos {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if strings.HasSuffix(name, ".git") {
			return fmt.Errorf("repo %q: remove the .git suffix; the gateway strips it from the request path, so this key could never match a push", name)
		}
		if c.Repos[name].URL == "" {
			return fmt.Errorf("repo %q: url is required", name)
		}
	}
	if err := quarantine.CheckNames(names); err != nil {
		return err
	}
	if err := c.validateDemo(names); err != nil {
		return err
	}
	switch c.Log.Level {
	case "", "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("log.level %q is not one of debug, info, warn, error", c.Log.Level)
	}
	switch c.Log.Format {
	case "", "text", "json":
	default:
		return fmt.Errorf("log.format %q is not text or json", c.Log.Format)
	}
	return nil
}

// validateDemo applies the demo rails. Outside demo mode it only refuses a
// repo marked demo, so a half-configured demo cannot run as a normal gateway.
// names is the sorted repo names.
func (c *Config) validateDemo(names []string) error {
	d := c.Demo
	if !d.Enabled {
		for _, name := range names {
			if c.Repos[name].Demo {
				return fmt.Errorf("repos.%s.demo requires demo.enabled", name)
			}
		}
		return nil
	}
	if d.PublicURL == "" {
		return fmt.Errorf("demo: demo.public_url is required")
	}
	origin := strings.TrimSuffix(d.PublicURL, "/") // a lone trailing slash is allowed
	if err := validateOrigin(origin); err != nil {
		return fmt.Errorf("demo: demo.public_url: %w", err)
	}
	if u, _ := url.Parse(origin); u == nil || u.Scheme != "https" {
		return fmt.Errorf("demo: demo.public_url %q must be an https origin", d.PublicURL)
	}
	if d.ResetInterval < time.Minute {
		return fmt.Errorf("demo: demo.reset_interval must be at least 1m")
	}
	if d.ResetWait <= 0 {
		return fmt.Errorf("demo: demo.reset_wait must be positive")
	}
	k := d.Caps
	if k.MaxPushBytes <= 0 || k.PushesPerIPPerMinute <= 0 || k.PushBurst <= 0 ||
		k.DecisionsPerIPPerMinute <= 0 || k.MaxHeldPushes <= 0 || k.MaxUpstreamRefs <= 0 ||
		k.FeedMaxStreams <= 0 || k.FeedStreamsPerIP <= 0 || k.TamperPerIPPerMinute <= 0 || k.TamperMaxLogBytes <= 0 {
		return fmt.Errorf("demo: every demo.caps value must be greater than zero")
	}
	if k.MaxPushBytes > maxDemoPushBytes {
		return fmt.Errorf("demo: demo.caps.max_push_bytes %d exceeds 100 MiB, Cloudflare's request body limit", k.MaxPushBytes)
	}
	if k.FeedStreamsPerIP > k.FeedMaxStreams {
		return fmt.Errorf("demo: demo.caps.feed_streams_per_ip %d exceeds demo.caps.feed_max_streams %d", k.FeedStreamsPerIP, k.FeedMaxStreams)
	}
	if k.TamperMaxLogBytes < minTamperLogBytes || k.TamperMaxLogBytes > maxTamperLogBytes {
		return fmt.Errorf("demo: demo.caps.tamper_max_log_bytes %d must be between %d and %d", k.TamperMaxLogBytes, minTamperLogBytes, maxTamperLogBytes)
	}
	v := c.Scan.Verify
	for _, p := range []struct {
		name string
		on   bool
	}{{"github", v.GitHub.Enabled}, {"slack", v.Slack.Enabled}, {"aws", v.AWS.Enabled}} {
		if p.on {
			return fmt.Errorf("demo: scan.verify.%s.enabled must be false: visitors' secrets must never be sent to a provider", p.name)
		}
	}
	if c.AdminListen != "" && !IsLoopbackListen(c.AdminListen) {
		return fmt.Errorf("demo: admin_listen %q must be empty or a loopback address", c.AdminListen)
	}
	if c.Upstream.SSHKeyPath != "" || c.Upstream.KnownHostsPath != "" {
		return fmt.Errorf("demo: upstream.ssh_key_path and upstream.known_hosts_path must be empty: a demo instance holds no real upstream credentials")
	}
	if len(c.DemoRepos()) == 0 {
		return fmt.Errorf("demo: at least one repo must set demo: true")
	}
	dataAbs, err := filepath.Abs(c.DataDir)
	if err != nil {
		return fmt.Errorf("demo: data_dir: %w", err)
	}
	for _, name := range names {
		p, err := LocalRepoPath(c.Repos[name].URL)
		if err != nil {
			return fmt.Errorf("demo: repo %q: %w", name, err)
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return fmt.Errorf("demo: repo %q: %w", name, err)
		}
		if !StrictlyInside(dataAbs, abs) {
			return fmt.Errorf("demo: repo %q: url %q must be a local path strictly inside data_dir (%s)", name, c.Repos[name].URL, dataAbs)
		}
	}
	return nil
}

// LocalRepoPath returns the filesystem path of a repo url that is a plain
// path or a file:// URL. Any other scheme, scp-style host:path or ssh://
// address is an error. The path is not made absolute.
func LocalRepoPath(raw string) (string, error) {
	if strings.HasPrefix(raw, "file://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", fmt.Errorf("url %q is not valid", raw)
		}
		if u.Host != "" && u.Host != "localhost" {
			return "", fmt.Errorf("url %q must be a local path, not a remote host", raw)
		}
		if u.Path == "" {
			return "", fmt.Errorf("url %q has no path", raw)
		}
		return u.Path, nil
	}
	if strings.Contains(raw, "://") {
		return "", fmt.Errorf("url %q must be a local path or file:// URL, not a network remote", raw)
	}
	if i := strings.IndexByte(raw, ':'); i >= 0 && !strings.Contains(raw[:i], "/") {
		return "", fmt.Errorf("url %q looks like an scp-style remote; it must be a local path", raw)
	}
	return raw, nil
}

// StrictlyInside reports whether child lies inside dir and is not dir itself.
// Both must be absolute and clean.
func StrictlyInside(dir, child string) bool {
	rel, err := filepath.Rel(dir, child)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// DemoRepos returns the names of repos marked demo, sorted.
func (c *Config) DemoRepos() []string {
	var out []string
	for name, r := range c.Repos {
		if r.Demo {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// IsDemoRepo reports whether name is a demo repo. Always false unless demo
// mode is enabled.
func (c *Config) IsDemoRepo(name string) bool {
	return c.Demo.Enabled && c.Repos[name].Demo
}

// IsLoopbackListen reports whether a listen address binds only to the local
// machine: 127.0.0.0/8, ::1 or "localhost". An empty host (":9090") or an
// unspecified one (0.0.0.0, ::) listens on every interface and is not
// loopback. Anything unparseable is treated as non-loopback, the safe answer.
func IsLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if i := strings.IndexByte(host, '%'); i >= 0 { // IPv6 zone, e.g. ::1%lo
		host = host[:i]
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// validateVerify checks scan.verify and rejects the removed verify_secrets.
func (s ScanConfig) validateVerify() error {
	if s.LegacyVerifySecrets != nil && *s.LegacyVerifySecrets {
		return fmt.Errorf("scan.verify_secrets is no longer supported: enable each provider with " +
			"scan.verify.<provider>.enabled (github, slack, aws); enabling one sends the credential to that provider")
	}
	v := s.Verify
	if v.Timeout <= 0 {
		return fmt.Errorf("scan.verify.timeout must be positive")
	}
	if v.Rate <= 0 {
		return fmt.Errorf("scan.verify.rate must be positive")
	}
	if v.Burst < 1 {
		return fmt.Errorf("scan.verify.burst must be at least 1")
	}
	if v.MaxCallsPerPush < 1 {
		return fmt.Errorf("scan.verify.max_calls_per_push must be at least 1")
	}
	if v.PushBudget <= 0 {
		return fmt.Errorf("scan.verify.push_budget must be positive")
	}
	if v.CacheTTL <= 0 {
		return fmt.Errorf("scan.verify.cache_ttl must be positive")
	}
	if v.CacheEntries < 1 {
		return fmt.Errorf("scan.verify.cache_entries must be at least 1")
	}
	for _, e := range []struct{ key, url string }{
		{"scan.verify.github.api_url", v.GitHub.APIURL},
		{"scan.verify.slack.api_url", v.Slack.APIURL},
		{"scan.verify.aws.sts_url", v.AWS.STSURL},
	} {
		if err := verify.ValidateEndpoint(e.url); err != nil {
			return fmt.Errorf("%s %w", e.key, err)
		}
	}
	if v.AWS.Region == "" {
		return fmt.Errorf("scan.verify.aws.region is required")
	}
	return nil
}

// Warnings returns human-readable problems that do not stop the gateway
// starting but that an operator should see in the logs. Unlike Validate,
// nothing here is an error.
func (c *Config) Warnings() []string {
	var w []string
	if c.Upstream.SSHKeyPath != "" && c.Upstream.KnownHostsPath == "" {
		w = append(w, "upstream.ssh_key_path is set but upstream.known_hosts_path is empty: "+
			"the upstream host key is not verified, so anyone on the network path can "+
			"impersonate the upstream; set known_hosts_path in production")
	}
	return w
}

// Paths derived from DataDir, so the layout is stated in exactly one place.
func (c *Config) DatabasePath() string  { return filepath.Join(c.DataDir, "gateway.db") }
func (c *Config) QuarantineDir() string { return filepath.Join(c.DataDir, "quarantine") }
func (c *Config) AuditLogPath() string  { return filepath.Join(c.DataDir, "audit.jsonl") }
func (c *Config) ReportsDir() string    { return filepath.Join(c.DataDir, "reports") }
func (c *Config) SocketPath() string    { return filepath.Join(c.DataDir, "hook.sock") }

// DemoDir holds demo-mode state.
func (c *Config) DemoDir() string { return filepath.Join(c.DataDir, "demo") }

// AdvisoryCacheDir holds fetched vulnerability records.
func (c *Config) AdvisoryCacheDir() string { return filepath.Join(c.DataDir, "advisories") }

// validateOrigin accepts "" or an absolute http(s) origin with no path, query,
// fragment or credentials: exactly what a browser sends in an Origin header.
func validateOrigin(o string) error {
	if o == "" {
		return nil
	}
	u, err := url.Parse(o)
	if err != nil {
		return fmt.Errorf("%q is not a valid URL", o)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%q must be an absolute http(s) origin such as https://gateway.example.com", o)
	}
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("%q must be only scheme://host[:port], with no path, query or credentials", o)
	}
	return nil
}
