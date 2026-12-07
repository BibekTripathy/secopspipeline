package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/authlimit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/baseline"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/dashboard"
	"github.com/BibekTripathy/SecOpsPipeline/internal/demo"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/hook"
	"github.com/BibekTripathy/SecOpsPipeline/internal/metrics"
	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
	"github.com/BibekTripathy/SecOpsPipeline/internal/quarantine"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/deps"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/iac"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/signature"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
	"github.com/BibekTripathy/SecOpsPipeline/internal/transport/githttp"
	"github.com/BibekTripathy/SecOpsPipeline/internal/upstream"
	"github.com/BibekTripathy/SecOpsPipeline/internal/verify"
)

// cutOffGrace bounds how long a forced shutdown waits for the handlers of
// connections it just dropped to record their outcome and clean up.
const cutOffGrace = 5 * time.Second

func runServe(args []string) error {
	fs := flagSet("serve")
	configPath := fs.String("config", defaultConfigPath, "configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	log := newLogger(cfg.Log.Level, cfg.Log.Format)
	for _, w := range cfg.Warnings() {
		log.Warn(w)
	}
	// Demo mode: refuse to start unless the disk matches the safety rails
	// (upstreams are bare repos inside data_dir), before anything is opened.
	if cfg.Demo.Enabled {
		if err := demo.CheckStartup(cfg); err != nil {
			return err
		}
		log.Warn(demoBanner(cfg))
	}

	pol := policy.Default()
	if cfg.PolicyFile != "" {
		if pol, err = policy.Load(cfg.PolicyFile); err != nil {
			return err
		}
	}

	// Per-repo policies and baselines are loaded and validated here, at
	// startup. A typo in one team's file must stop the gateway coming
	// up, not surface weeks later as a failed push for that team alone.
	policies := policy.NewSet(pol)
	for name, repo := range cfg.Repos {
		if repo.PolicyFile == "" {
			continue
		}
		if err := policies.LoadFor(name, repo.PolicyFile); err != nil {
			return err
		}
	}

	var globalBaseline *baseline.Baseline
	if cfg.BaselineFile != "" {
		if globalBaseline, err = baseline.Load(cfg.BaselineFile); err != nil {
			return err
		}
	}
	baselines := baseline.NewSet(globalBaseline)
	for name, repo := range cfg.Repos {
		if repo.BaselineFile == "" {
			continue
		}
		if err := baselines.LoadFor(name, repo.BaselineFile); err != nil {
			return err
		}
	}
	// An exception that has lapsed is worth saying out loud: the finding
	// is about to come back and somebody has to decide again.
	for name, b := range baselines.All() {
		for _, e := range b.Expired(time.Now()) {
			log.Warn("baseline entry has expired and no longer applies",
				"repo", name, "rule", e.Rule, "path", e.Path, "reason", e.Reason)
		}
	}

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}

	ctx, stop := signalContext()
	defer stop()

	db, err := store.Open(ctx, cfg.DatabasePath())
	if err != nil {
		return err
	}
	defer db.Close()

	// Demo mode only: nil in normal mode, which gets no gate, timer or watcher.
	dr := newDemoRuntime(cfg, db, log)
	if dr != nil {
		// The reserved visitor user and the in-memory salt; refuses to start
		// if an enabled demo-visitor user exists.
		if err := dr.Prepare(ctx); err != nil {
			return err
		}
	}

	qm, err := quarantine.New(cfg.QuarantineDir(), quarantine.Options{
		FetchTimeout:     cfg.Upstream.FetchTimeout,
		FetchMinInterval: cfg.Upstream.FetchMinInterval,
	})
	if err != nil {
		return err
	}

	// Reclaim directories orphaned by a crash. Failure never blocks startup.
	if err := sweepQuarantine(ctx, db, qm, sweepGrace, log); err != nil {
		log.Warn("quarantine sweep", "error", err)
	}

	auditLog, err := audit.Open(cfg.AuditLogPath(), audit.WithLogger(log))
	if err != nil {
		return err
	}
	defer auditLog.Close()

	if dr != nil {
		// First run: start from a known empty state with a demo-reset first
		// audit entry. Nothing else is running yet, so no gate contention.
		if did, err := dr.InitialReset(ctx); err != nil {
			return fmt.Errorf("initial demo reset: %w", err)
		} else if did {
			log.Info("demo initialised: no previous epoch found")
		}
		// Record the starting epoch, so the watcher only fires for resets
		// that happen from now on.
		dr.Watcher.Check()
	}

	pusher := &upstream.Pusher{
		SSHKeyPath:     cfg.Upstream.SSHKeyPath,
		KnownHostsPath: cfg.Upstream.KnownHostsPath,
	}
	// A bad deploy key must fail here, not on someone's push.
	if err := pusher.CheckKey(); err != nil {
		return err
	}

	binary, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate gateway binary for the hook: %w", err)
	}
	if binary, err = filepath.EvalSymlinks(binary); err != nil {
		return fmt.Errorf("resolve gateway binary path: %w", err)
	}

	verifier := buildVerifier(cfg, log)

	scanners := scanner.NewRegistry(
		gateway.NewSecretsScanner(verifier),
		signature.New(cfg.Scan.RequireSignedCommits),
	)
	if cfg.Scan.IaC {
		scanners.Register(iac.New())
	}
	if cfg.Scan.Dependencies.Enabled {
		scanners.Register(newDepsScanner(cfg, log))
	}

	reg := metrics.New()
	reg.SetHeldGauge(func() int {
		held, err := db.ListHeldPushes(context.Background(), store.HeldPending)
		if err != nil {
			return -1
		}
		return len(held)
	})

	reg.SetForwardGauge(func() int {
		n, err := db.CountForwards(context.Background(), store.ForwardPending)
		if err != nil {
			return -1
		}
		return n
	})

	g := gateway.New(&gateway.Gateway{
		Config:     cfg,
		Policies:   policies,
		Scanners:   scanners,
		Quarantine: qm,
		Pusher:     pusher,
		Audit:      auditLog,
		Held:       db,
		Forwards:   db,
		Baselines:  baselines,
		Metrics:    reg,
		Log:        log,
		BinaryPath: binary,
		Gate:       dr.Gate(),
		Admit:      dr.Admit(),
	})

	hookSrv := hook.NewServer(cfg.SocketPath(), g.Decide, log)
	if err := hookSrv.Listen(); err != nil {
		return err
	}
	// Closed explicitly at the end of a clean shutdown, so that "gateway
	// stopped" really is the last line; the defer covers every early return.
	closeHook := sync.OnceFunc(func() { hookSrv.Close() })
	defer closeHook()

	// ctx (the signal context) means "stop accepting new work". It must not
	// reach a decision that is already being made: a push scanned when SIGTERM
	// arrives is owed its real verdict, so the hook server decides on a
	// separate work context. It is cancelled only after the drain, or when the
	// drain deadline passes and in-flight scans have to be aborted.
	workCtx, cancelWork := context.WithCancel(context.Background())
	defer cancelWork()
	go func() {
		if err := hookSrv.Serve(workCtx); err != nil {
			log.Error("hook server stopped", "error", err)
		}
	}()

	gitAuthLimit, err := authlimit.New(cfg.Limits.AuthFailures.Limiter(), authlimit.WithClock(time.Now))
	if err != nil {
		return fmt.Errorf("limits.auth_failures: %w", err)
	}
	gitSrv := &githttp.Server{
		Auth:         db,
		Pushes:       g,
		Log:          log,
		Repos:        func(name string) bool { _, ok := cfg.Repos[name]; return ok },
		MaxBodyBytes: cfg.Scan.MaxPushBytes,

		MaxConcurrentPushes: cfg.Limits.MaxConcurrentPushes,
		PushesPerMinute:     cfg.Limits.PushesPerMinute,
		PushBurst:           cfg.Limits.PushBurst,
		AuthLimit:           gitAuthLimit,
		Metrics:             reg,
		Demo:                dr.GitAccess(cfg.Scan.MaxPushBytes),
	}
	// The anchors the Anchorer publishes go through this sink: it only forwards
	// to the log, and remembers what it published so the public audit page can
	// show exactly those anchors.
	anchors := audit.NewRecordingSink(audit.LogSink{Logger: log})
	if dr != nil {
		// Visitor limiter keys are salted hashes: forget them with the salt.
		dr.Watcher.OnReset(func(string) { gitSrv.ResetDemoLimits() })
		// The public pages exist in demo mode only, on this listener only; the
		// admin listener is untouched.
		if err := dr.mountPublic(gitSrv, &gateway.Reviewer{
			Config: cfg, DB: db, Audit: auditLog, Outbox: g.Outbox(), Gate: dr.Gate(),
		}, anchors); err != nil {
			return err
		}
	}
	// Operational endpoints live on their own listener: /metrics
	// describes the organisation's security posture and is not
	// something to hand to everyone holding a push token.
	var adminMux *http.ServeMux
	if cfg.AdminListen != "" {
		adminMux = githttp.AdminMux(reg.Handler(), func() error {
			return db.SQL().PingContext(ctx)
		}, gateway.Version)
		// Only ever on the admin mux, never the git listener below.
		// The dashboard decides holds through the same Reviewer the
		// `gateway review` CLI builds, over this process's audit log and
		// outbox, so there is one decision path and one audit writer.
		data := dashboard.Data{
			DB: db,
			Reviewer: &gateway.Reviewer{
				Config: cfg, DB: db, Audit: auditLog, Outbox: g.Outbox(), Gate: dr.Gate(),
			},
			AuditPath:  cfg.AuditLogPath(),
			HoldExpiry: cfg.HoldExpiry,
		}
		dash, err := mountDashboardServer(adminMux, cfg.AdminListen, cfg.Dashboard, db, data, reg, log)
		if err != nil {
			return err
		}
		if dr != nil && dash != nil {
			// A reset replaced the audit chain and everything an admin
			// session or the overview derived from it.
			dr.Watcher.OnReset(func(string) { dash.ResetState() })
		}
	}

	// One resolver wraps both listeners (git and admin/dashboard), so every
	// client address in a log line comes from the same place.
	var adminIn http.Handler
	if adminMux != nil {
		adminIn = adminMux
	}
	gitHandler, adminHandler, err := clientIPHandlersAnon(cfg, dr.Anonymiser(), gitSrv, adminIn)
	if err != nil {
		return err
	}
	var adminSrv *http.Server
	if adminHandler != nil {
		adminSrv = &http.Server{
			Addr:              cfg.AdminListen,
			Handler:           adminHandler,
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			if err := adminSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("admin listener stopped", "error", err)
			}
		}()
		log.Info("admin endpoints listening", "addr", cfg.AdminListen,
			"paths", []string{"/metrics", "/healthz", "/readyz"})
	}

	// Publish the audit head so truncation or a rewrite of the log can be
	// detected later. Failures are logged, never fatal to pushes. The final
	// anchor at shutdown is taken at the end of this function.
	var anchorer *audit.Anchorer
	anchorDone := make(chan struct{})
	if cfg.Audit.AnchorInterval > 0 {
		anchorer = audit.NewAnchorer(auditLog, anchors, log)
		go func() {
			defer close(anchorDone)
			anchorer.Run(ctx, cfg.Audit.AnchorInterval)
		}()
	} else {
		close(anchorDone)
	}

	// Reclaim quarantine repositories from holds nobody reviews.
	if cfg.HoldExpiry > 0 {
		go runHoldExpiry(ctx, cfg, db, auditLog, dr.Gate(), log)
	}

	// Demo mode: reset on schedule, and notice resets done by the CLI.
	// The salt rotation, visitor limiter reset and dashboard reset were all
	// registered on dr.Watcher above, before the watcher starts.
	if dr != nil {
		go dr.RunFeed(ctx)
		go dr.Watcher.Run(ctx, epochPollEvery)
		go dr.RunTimer(ctx)
	}

	// Deliver released pushes the upstream has not accepted yet, including
	// any left pending by a previous run.
	retrierDone := make(chan struct{})
	go func() {
		defer close(retrierDone)
		g.Outbox().Run(ctx, cfg.Upstream.ForwardRetryInterval)
	}()

	httpSrv := &http.Server{
		Addr:    cfg.Listen,
		Handler: gitHandler,
		// No write timeout: a large push legitimately takes a long time, and
		// the scan timeout already bounds the part we control.
		ReadHeaderTimeout: 30 * time.Second,
	}

	// The drain: on the signal, stop accepting and wait (up to
	// server.shutdown_timeout) for pushes already in flight. runServe waits
	// for it, because net/http's ListenAndServe returns the moment Shutdown
	// is called, not when it finishes. The channel carries whether the
	// deadline was hit.
	drained := make(chan bool, 1)
	go func() {
		<-ctx.Done()
		log.Info("shutting down; waiting for in-flight pushes")
		// Event streams never end on their own, so close them first or
		// Shutdown waits for them until its deadline.
		dr.CloseFeed()

		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
		defer cancel()
		var (
			wg      sync.WaitGroup
			mu      sync.Mutex
			expired bool
		)
		shutdown := func(name string, srv *http.Server) {
			defer wg.Done()
			if err := srv.Shutdown(shutdownCtx); err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					mu.Lock()
					expired = true
					mu.Unlock()
					return
				}
				log.Warn("shutdown", "server", name, "error", err)
			}
		}
		wg.Add(1)
		go shutdown("git", httpSrv)
		if adminSrv != nil {
			wg.Add(1)
			go shutdown("admin", adminSrv)
		}
		wg.Wait()

		if expired {
			log.Warn("shutdown deadline reached; cutting off in-flight pushes",
				"in_flight", g.InFlight(), "shutdown_timeout", cfg.Server.ShutdownTimeout.String())
			// Abort the scans first, then drop the connections.
			cancelWork()
			if adminSrv != nil {
				adminSrv.Close()
			}
			httpSrv.Close()
			// Handlers need a moment to notice, record and clean up; keep
			// the audit log and database open that long, but not forever.
			for end := time.Now().Add(cutOffGrace); g.InFlight() > 0 && time.Now().Before(end); {
				time.Sleep(25 * time.Millisecond)
			}
		}
		cancelWork()
		drained <- expired
	}()

	log.Info("gateway listening",
		"addr", cfg.Listen,
		"scanners", g.Scanners.Names(),
		"policy_default", pol.Default,
		"fail_closed", pol.FailClosed,
		"repo_policy_overrides", policies.Overrides())

	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	// ListenAndServe returned because Shutdown was called, which does not mean
	// the drain is over. Nothing below may run until it is.
	deadlineHit := <-drained
	stop()
	<-retrierDone
	<-anchorDone
	if anchorer != nil {
		// ctx is cancelled by now, so use a fresh one.
		anchorCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := anchorer.Tick(anchorCtx); err != nil {
			log.Warn("final audit anchor failed", "error", err)
		}
		cancel()
	}
	// Waits for hook verdicts still being written; the audit log and the
	// database close after this, via their defers.
	closeHook()
	if deadlineHit {
		log.Warn("gateway stopped", "shutdown_deadline_reached", true)
	} else {
		log.Info("gateway stopped")
	}
	return nil
}

// buildVerifier returns the credential verifier for pushes, or nil (the
// interface's nil, so the scanner marks findings unknown/disabled) when no
// provider is enabled. Only `gateway serve` verifies: `gateway scan` and the
// review-note check always pass nil.
func buildVerifier(cfg *config.Config, log *slog.Logger) secrets.Verifier {
	v := cfg.Scan.Verify
	var providers []verify.Provider

	// Each provider is opt-in: an enabled one SENDS THE CREDENTIALS IT
	// MATCHES TO THAT PROVIDER. All share one HTTP client, which never
	// follows a redirect.
	client := verify.NewHTTPClient(v.Timeout)
	if v.GitHub.Enabled {
		providers = append(providers, verify.NewGitHub(v.GitHub.APIURL, client))
	}
	if v.Slack.Enabled {
		providers = append(providers, verify.NewSlack(v.Slack.APIURL, client))
	}
	if v.AWS.Enabled {
		providers = append(providers, verify.NewAWS(v.AWS.STSURL, v.AWS.Region, client))
	}

	if len(providers) == 0 {
		return nil
	}
	names := make([]string, len(providers))
	for i, p := range providers {
		names[i] = p.Name()
	}
	log.Warn("credential verification is on: matched credentials are SENT TO THEIR PROVIDER", "providers", names)
	return verify.NewEngine(providers, verify.Options{
		Timeout:         v.Timeout,
		Rate:            v.Rate,
		Burst:           v.Burst,
		MaxCallsPerPush: v.MaxCallsPerPush,
		PushBudget:      v.PushBudget,
		CacheTTL:        v.CacheTTL,
		CacheEntries:    v.CacheEntries,
		Log:             log,
	})
}

// newDepsScanner builds the dependency scanner from configuration.
//
// The cache lives for the life of the process, so a repository's
// dependencies are looked up once rather than on every push.
func newDepsScanner(cfg *config.Config, log *slog.Logger) *deps.Scanner {
	// Prefer a cache that survives a restart; fall back to memory if
	// the directory cannot be created, since a missing cache slows
	// pushes down rather than breaking them.
	var cache deps.Cache
	disk, err := deps.NewDiskCache(cfg.AdvisoryCacheDir(), cfg.Scan.Dependencies.CacheTTL)
	if err != nil {
		log.Warn("advisory disk cache unavailable, using memory", "error", err)
		cache = deps.NewMemoryCache()
	} else {
		cache = disk
	}

	client := deps.NewOSVClient(cache)
	if e := cfg.Scan.Dependencies.Endpoint; e != "" {
		client.Endpoint = e
	}

	s := deps.New(client, deps.GoModParser{}, deps.RequirementsParser{}, deps.NpmLockParser{})
	if t := cfg.Scan.Dependencies.Timeout; t > 0 {
		s.Timeout = t
	}
	return s
}

// runHoldExpiry periodically resolves held pushes nobody reviewed and
// reclaims their quarantine repositories.
//
// Without it, a hold that is never looked at keeps a bare repository on
// disk indefinitely. The interval is a fraction of the expiry window, so
// a push is reclaimed reasonably soon after lapsing without the check
// itself being frequent.
func runHoldExpiry(ctx context.Context, cfg *config.Config, db *store.DB,
	auditLog *audit.Log, gate gateway.Gate, log *slog.Logger) {

	interval := cfg.HoldExpiry / 12
	if interval < time.Minute {
		interval = time.Minute
	}
	if interval > time.Hour {
		interval = time.Hour
	}

	// Expiry only resolves holds, so no Outbox is needed (it is for Approve).
	reviewer := &gateway.Reviewer{Config: cfg, DB: db, Audit: auditLog, Gate: gate}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// An audit failure leaves the remaining holds pending (the
			// decision could not be recorded, so it must not happen); the
			// next tick retries them.
			stale, err := reviewer.Expire(ctx, cfg.HoldExpiry)
			if errors.Is(err, gateway.ErrResetting) {
				log.Info("hold expiry skipped: demo is resetting; will retry next tick")
				continue
			}
			if err != nil {
				log.Error("expire held pushes: holds left pending, will retry next tick",
					"error", err, "expired_before_failure", len(stale))
			}
			if len(stale) > 0 {
				log.Info("expired held pushes nobody reviewed",
					"count", len(stale), "older_than", cfg.HoldExpiry)
			}
		}
	}
}
