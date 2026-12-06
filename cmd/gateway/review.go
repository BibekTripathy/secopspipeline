package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/upstream"
)

func runReview(args []string) error {
	fs := flagSet("review")
	configPath := fs.String("config", defaultConfigPath, "configuration file")
	list := fs.Bool("list", false, "list pushes awaiting review")
	show := fs.String("show", "", "show one held push in full")
	approve := fs.String("approve", "", "approve and forward a held push")
	reject := fs.String("reject", "", "reject a held push")
	expire := fs.Duration("expire", 0, "expire pending pushes older than this")
	expireID := fs.String("expire-id", "", "expire one held push now (requires -as and -note)")
	as := fs.String("as", "", "username of the reviewer making the decision")
	note := fs.String("note", "", "why the push is approved, rejected or expired (required with -approve, -reject and -expire-id)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	// Checked before anything is opened, so the mistake is reported at once.
	if (*approve != "" || *reject != "" || *expireID != "") && strings.TrimSpace(*note) == "" {
		return fmt.Errorf("-note is required with -approve, -reject and -expire-id: say why the push is approved, rejected or expired")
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

	r := &gateway.Reviewer{
		Config: cfg,
		DB:     db,
		Audit:  auditLog,
		// In demo mode this keeps a decision from overlapping a reset run
		// by another process; nil otherwise.
		Gate: demoGate(cfg),
		// Approvals are delivered through the same outbox as released
		// pushes, so a failed forward is retried by `gateway retry` or the
		// running gateway.
		Outbox: &gateway.Outbox{
			Config: cfg,
			Store:  db,
			Pusher: &upstream.Pusher{
				SSHKeyPath:     cfg.Upstream.SSHKeyPath,
				KnownHostsPath: cfg.Upstream.KnownHostsPath,
			},
			Audit: auditLog,
			Log:   newLogger(cfg.Log.Level, cfg.Log.Format),
		},
	}

	switch {
	case *list:
		return listHeld(ctx, r)
	case *show != "":
		return showHeld(ctx, r, *show)
	case *approve != "":
		rev, err := gateway.ResolveReviewer(ctx, db, *as)
		if err != nil {
			return err
		}
		res, err := r.Approve(ctx, *approve, rev, "cli", *note)
		if errors.Is(err, gateway.ErrAlreadyApproved) {
			// Approving twice is harmless: report it, do not fail.
			fmt.Println(err)
			return nil
		}
		if err != nil {
			return err
		}
		fmt.Println(approvedMessage(res))
		return nil
	case *reject != "":
		rev, err := gateway.ResolveReviewer(ctx, db, *as)
		if err != nil {
			return err
		}
		if err := r.Reject(ctx, *reject, rev, "cli", *note); err != nil {
			return err
		}
		fmt.Printf("rejected %s; nothing was forwarded\n", *reject)
		return nil
	case *expireID != "":
		rev, err := gateway.ResolveReviewer(ctx, db, *as)
		if err != nil {
			return err
		}
		err = r.ExpireHold(ctx, *expireID, rev, "cli", *note)
		if errors.Is(err, gateway.ErrAlreadyExpired) {
			// Expiring twice is harmless: report it, do not fail.
			fmt.Println(err)
			return nil
		}
		if err != nil {
			return err
		}
		fmt.Printf("expired %s; nothing was forwarded\n", *expireID)
		return nil
	case *expire > 0:
		stale, err := r.Expire(ctx, *expire)
		if err != nil {
			return err
		}
		fmt.Printf("expired %d push(es) older than %s\n", len(stale), *expire)
		return nil
	}

	return fmt.Errorf("nothing to do: pass -list, -show, -approve, -reject, -expire or -expire-id")
}

// approvedMessage says the push is queued, and whether the first delivery
// attempt already landed it. Approval never means "forwarded" by itself.
func approvedMessage(res gateway.ApproveResult) string {
	state := "pending retry"
	switch {
	case res.Forwarded():
		state = "forwarded"
	case res.Attempted && res.Forward.Result == gateway.ResultAbandoned:
		state = "needs an operator: gateway retry -all"
	}
	msg := fmt.Sprintf("approved %s; queued for forwarding (state: %s)", res.PushID, state)
	if res.Attempted && !res.Forwarded() && res.Forward.Detail != "" {
		msg += "\n  first attempt: " + res.Forward.Detail
	}
	return msg
}

func listHeld(ctx context.Context, r *gateway.Reviewer) error {
	held, err := r.Pending(ctx)
	if err != nil {
		return err
	}
	if len(held) == 0 {
		fmt.Println("nothing awaiting review")
		return nil
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tREPO\tREF\tACTOR\tFINDINGS\tWAITING")
	for _, h := range held {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\n",
			h.ID, h.Repo, gateway.DisplayRef(h.Ref), h.ActorUsername, len(h.Findings), gateway.Waited(h.Age()))
	}
	return w.Flush()
}

func showHeld(ctx context.Context, r *gateway.Reviewer, id string) error {
	h, err := r.Get(ctx, id)
	if err != nil {
		return err
	}

	fmt.Printf("push     %s\nrepo     %s\nref      %s\n", h.ID, h.Repo, gateway.DisplayRef(h.Ref))
	fmt.Printf("commits  %s..%s\nactor    %s\nstate    %s\nwaiting  %s\n\n",
		gateway.ShortRev(h.OldRev), gateway.ShortRev(h.NewRev), h.ActorUsername, h.State, gateway.Waited(h.Age()))

	if len(h.Findings) == 0 {
		fmt.Println("no findings recorded")
	} else {
		fmt.Printf("%d finding(s):\n\n", len(h.Findings))
		for _, f := range h.Findings {
			fmt.Printf("  %-9s %-28s %s\n", f.Severity, f.RuleID, gateway.FindingLocation(f))
			fmt.Printf("            %s\n", gateway.FindingSummary(f))
		}
	}

	if len(h.Reasons) > 0 {
		fmt.Println("\nwhy it was held:")
		for _, reason := range h.Reasons {
			fmt.Printf("  - %s\n", reason)
		}
	}
	fmt.Printf("\napprove with:  gateway review -approve %s -as <you> -note \"<why>\"\n", h.ID)
	fmt.Printf("reject with:   gateway review -reject  %s -as <you> -note \"<why>\"\n", h.ID)
	fmt.Printf("expire with:   gateway review -expire-id %s -as <you> -note \"<why>\"\n", h.ID)
	return nil
}
