package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"text/tabwriter"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/upstream"
)

func runRetry(args []string) error {
	fs := flagSet("retry")
	configPath := fs.String("config", defaultConfigPath, "configuration file")
	pushID := fs.String("push", "", "retry this push now, whether it is due or dead")
	all := fs.Bool("all", false, "also re-queue dead pushes, with a fresh attempt budget")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pushID != "" && *all {
		return fmt.Errorf("-push and -all are alternatives: -push already retries a dead push")
	}

	ctx := context.Background()
	cfg, db, err := openDB(ctx, *configPath)
	if err != nil {
		return err
	}
	defer db.Close()

	auditLog, err := audit.Open(cfg.AuditLogPath())
	if err != nil {
		return err
	}
	defer auditLog.Close()

	ob := &gateway.Outbox{
		Config: cfg,
		Store:  db,
		Pusher: &upstream.Pusher{
			SSHKeyPath:     cfg.Upstream.SSHKeyPath,
			KnownHostsPath: cfg.Upstream.KnownHostsPath,
		},
		Audit: auditLog,
		Log:   newLogger(cfg.Log.Level, cfg.Log.Format),
		Gate:  demoGate(cfg),
	}
	return retryForwards(ctx, os.Stdout, ob, gateway.RetryFilter{PushID: *pushID, IncludeDead: *all})
}

// retryForwards runs the shared retry and prints one line per push. It
// returns an error if any push still has not been delivered, so scripts can
// tell.
func retryForwards(ctx context.Context, w io.Writer, ob *gateway.Outbox, f gateway.RetryFilter) error {
	if ob.Log == nil {
		ob.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	outcomes, err := ob.Retry(ctx, f)
	if err != nil {
		return err
	}
	if len(outcomes) == 0 {
		fmt.Fprintln(w, "nothing to retry")
		return nil
	}

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PUSH\tREPO\tRESULT\tATTEMPTS\tDETAIL")
	undelivered := 0
	for _, o := range outcomes {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n", o.PushID, o.Repo, o.Result, o.Attempts, o.Detail)
		if o.Result != gateway.ResultForwarded {
			undelivered++
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if undelivered > 0 {
		return fmt.Errorf("%d of %d push(es) not delivered", undelivered, len(outcomes))
	}
	return nil
}
