package demo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/hook"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// branchRe is the only ref a visitor may push: refs/heads/try/<name>.
var branchRe = regexp.MustCompile(`^refs/heads/try/[A-Za-z0-9._-]{1,64}$`)

// Admission decides whether a push into a demo repository may even be
// considered, before any scanner runs. It applies to every push into a demo
// repo, token holders included, and to nothing else. Gateway.Admit is set to
// its Admit method in demo mode only.
type Admission struct {
	Cfg *config.Config
	DB  *store.DB
	// Now defaults to time.Now.
	Now func() time.Time
}

// Admit returns nil when the push may proceed, or an error whose text is
// shown to the pusher verbatim.
//
// Rules, in order: every update must create or move refs/heads/try/<name>
// (no deletions, no other refs); then, when the demo is full (too many
// pending holds, or too many refs upstream once this push's new branches are
// added), every push is refused until the next reset, not only the ones that
// would be held.
func (a *Admission) Admit(ctx context.Context, repo string, _ auth.Identity, updates []hook.RefUpdate) error {
	if !a.Cfg.IsDemoRepo(repo) {
		return nil
	}
	for _, u := range updates {
		if strings.Trim(u.NewRev, "0") == "" {
			return errors.New("demo: deleting branches is not allowed here")
		}
		if !branchRe.MatchString(u.Ref) {
			return fmt.Errorf("demo: only branches named try/<name> can be pushed here (got %s)", secrets.Mask(u.Ref))
		}
	}

	full, err := a.full(ctx, repo, updates)
	if err != nil {
		// Fail closed: without a count the caps cannot be enforced.
		return errors.New("demo: could not check the demo's capacity; try again in a minute")
	}
	if full {
		now := time.Now
		if a.Now != nil {
			now = a.Now
		}
		next := NextReset(now(), a.Cfg.Demo.ResetInterval)
		return fmt.Errorf("demo is full, next reset at %s", next.UTC().Format("2006-01-02 15:04 UTC"))
	}
	return nil
}

// full reports whether a cap is reached: pending holds across the demo repos,
// or upstream branch refs plus the branches this push would create.
func (a *Admission) full(ctx context.Context, repo string, updates []hook.RefUpdate) (bool, error) {
	caps := a.Cfg.Demo.Caps

	held, err := a.DB.ListHeldPushes(ctx, store.HeldPending)
	if err != nil {
		return false, err
	}
	pending := 0
	for _, h := range held {
		if a.Cfg.IsDemoRepo(h.Repo) {
			pending++
		}
	}
	if pending >= caps.MaxHeldPushes {
		return true, nil
	}

	total, own := 0, map[string]bool{}
	for _, name := range a.Cfg.DemoRepos() {
		path, err := config.LocalRepoPath(a.Cfg.Repos[name].URL)
		if err != nil {
			return false, err
		}
		refs, err := upstreamBranches(ctx, path)
		if err != nil {
			return false, err
		}
		total += len(refs)
		if name == repo {
			for _, r := range refs {
				own[r] = true
			}
		}
	}
	// Branches this push would newly create in its own repo; a ref the
	// upstream already has is only moved, and counts once.
	seen := map[string]bool{}
	for _, u := range updates {
		if !own[u.Ref] && !seen[u.Ref] {
			seen[u.Ref] = true
			total++
		}
	}
	return total > caps.MaxUpstreamRefs, nil
}

// upstreamBranches lists refs/heads in a bare repository.
func upstreamBranches(ctx context.Context, path string) ([]string, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", path, "for-each-ref", "--format=%(refname)", "refs/heads")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("list refs in %s: %w: %s", path, err, strings.TrimSpace(stderr.String()))
	}
	var refs []string
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			refs = append(refs, l)
		}
	}
	return refs, nil
}
