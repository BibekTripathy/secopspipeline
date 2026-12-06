package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/demo"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

const demoUsage = `usage: gateway demo <subcommand> [flags]

subcommands:
  reset     wipe the demo: holds, forwards, quarantine, reports, upstream
            repos and the audit chain (users and tokens are kept)

run "gateway demo reset -h" for its flags
`

func runDemo(args []string) error {
	return runDemoTo(os.Stdout, args)
}

// runDemoTo is runDemo writing its report to out.
func runDemoTo(out io.Writer, args []string) error {
	if len(args) == 0 || args[0] != "reset" {
		fmt.Fprint(os.Stderr, demoUsage)
		if len(args) > 0 && args[0] != "-h" && args[0] != "-help" && args[0] != "--help" {
			return fmt.Errorf("unknown demo subcommand %q", args[0])
		}
		return fmt.Errorf("a demo subcommand is required")
	}
	return runDemoReset(out, args[1:])
}

func runDemoReset(out io.Writer, args []string) error {
	fs := flagSet("demo reset")
	configPath := fs.String("config", defaultConfigPath, "configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	if !cfg.Demo.Enabled {
		return fmt.Errorf("demo mode is not enabled in %s; refusing to wipe anything", *configPath)
	}

	ctx := context.Background()
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	db, err := store.Open(ctx, cfg.DatabasePath())
	if err != nil {
		return err
	}
	defer db.Close()

	now := time.Now()
	gate := demo.NewGate(cfg.DemoDir(), cfg.Demo.ResetWait)
	res, err := demo.Reset(ctx, cfg, db, gate, now)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "demo reset complete\n")
	fmt.Fprintf(out, "  removed:      %d held pushes, %d queued forwards\n", res.Holds, res.Forwards)
	fmt.Fprintf(out, "  audit chain:  replaced %d entries (head %s)\n", res.PrevAuditEntries, res.PrevAuditHead)
	for _, u := range res.Upstreams {
		fmt.Fprintf(out, "  upstream:     recreated %s\n", u)
	}
	fmt.Fprintf(out, "  epoch:        %s\n", res.Epoch)
	fmt.Fprintf(out, "  next reset:   %s\n", demo.NextReset(now, cfg.Demo.ResetInterval).Format(time.RFC3339))
	return nil
}
