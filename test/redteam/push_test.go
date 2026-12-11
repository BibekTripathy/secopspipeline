package redteam

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gitutil"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// pushFixture is one repo holding the whole corpus in history.
type pushFixture struct {
	target *scanner.Target
	// oid maps a case name to the blob its content became.
	oid map[string]string
}

// buildPushFixture commits every corpus case (positives and negatives) in
// batches of commits, then adds an unrelated tip commit that deletes all of
// them. The net diff of the push therefore contains none of the corpus, so a
// case is only found if scanning covers every blob the push introduces --
// the same property gateway.describe relies on.
func buildPushFixture(t *testing.T, cases []Case) *pushFixture {
	t.Helper()
	return buildPushFixtureMsg(t, cases, "unrelated tip")
}

// buildPushFixtureMsg is buildPushFixture with the tip commit's message
// chosen by the caller, for tests that put the credential in the message.
func buildPushFixtureMsg(t *testing.T, cases []Case, tipMessage string) *pushFixture {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}
	dir := t.TempDir()
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=redteam", "GIT_AUTHOR_EMAIL=redteam@example.com",
			"GIT_COMMITTER_NAME=redteam", "GIT_COMMITTER_EMAIL=redteam@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(rel, content string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	git("init", "--quiet", "--initial-branch=main")
	git("config", "commit.gpgsign", "false")
	write("README.md", "# base\n")
	git("add", "-A")
	git("commit", "--quiet", "-m", "base")
	oldRev := git("rev-parse", "HEAD")
	git("checkout", "--quiet", "-b", "feature")

	// Each case lives under its own directory so identical file names
	// (.env, main.tf) do not collide.
	rel := func(i int, c Case) string { return fmt.Sprintf("c%03d/%s", i, c.Path) }
	const perCommit = 10
	for i, c := range cases {
		write(rel(i, c), c.Content)
		if (i+1)%perCommit == 0 || i == len(cases)-1 {
			git("add", "-A")
			git("commit", "--quiet", "-m", fmt.Sprintf("corpus batch ending %d", i))
		}
	}

	// Record blob ids while the files still exist in the tree.
	paths := map[string]string{} // path -> oid
	for _, line := range strings.Split(git("ls-files", "-s"), "\n") {
		meta, p, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		f := strings.Fields(meta)
		paths[p] = f[1]
	}
	oid := map[string]string{}
	for i, c := range cases {
		oid[c.Name] = paths[rel(i, c)]
	}

	// Unrelated tip commit: remove the whole corpus, add a harmless file.
	for i, c := range cases {
		if err := os.Remove(filepath.Join(dir, rel(i, c))); err != nil {
			t.Fatal(err)
		}
	}
	write("docs/notes.txt", "nothing to see here\n")
	git("add", "-A")
	git("commit", "--quiet", "-m", tipMessage)
	newRev := git("rev-parse", "HEAD")

	// In pre-receive no ref points at the pushed commits yet, and
	// PushedBlobs treats anything reachable from an existing ref as already
	// known. Drop the branch so the objects are present but unreferenced.
	git("checkout", "--quiet", "main")
	git("branch", "--quiet", "-D", "feature")

	// Describe the push exactly as gateway.describe does.
	ctx := context.Background()
	repo := gitutil.At(dir)
	commits, err := gitutil.NewCommits(ctx, repo, oldRev, newRev)
	if err != nil {
		t.Fatalf("NewCommits: %v", err)
	}
	files, err := gitutil.ChangedFiles(ctx, repo, oldRev, newRev)
	if err != nil {
		t.Fatalf("ChangedFiles: %v", err)
	}
	blobs, err := gitutil.PushedBlobs(ctx, repo, oldRev, newRev)
	if err != nil {
		t.Fatalf("PushedBlobs: %v", err)
	}
	br, err := gitutil.NewBlobReader(ctx, repo)
	if err != nil {
		t.Fatalf("NewBlobReader: %v", err)
	}
	t.Cleanup(func() { br.Close() })

	return &pushFixture{
		oid: oid,
		target: &scanner.Target{
			Repo: "redteam/corpus", Git: repo, Ref: "refs/heads/main",
			OldRev: oldRev, NewRev: newRev, Commits: commits, Files: files,
			NewBlobs: blobs, Blobs: br,
		},
	}
}

// findingsByBlob scans the push and groups findings by blob id. git stores
// identical content once and PushedBlobs reports it under one path, so
// matching by blob id keeps duplicate-content cases from reading as misses.
func findingsByBlob(t *testing.T, s *secrets.Scanner, tg *scanner.Target) map[string][]finding.Finding {
	t.Helper()
	pathOID := map[string]string{}
	for _, b := range tg.NewBlobs {
		pathOID[b.Path] = b.Blob
	}
	found, err := s.Scan(context.Background(), tg)
	if err != nil {
		t.Fatalf("secrets Scan: %v", err)
	}
	out := map[string][]finding.Finding{}
	for _, f := range found {
		out[pathOID[f.File]] = append(out[pathOID[f.File]], f)
	}
	return out
}

// pushResult is what the push-path measurement counts, shared by the test and
// the report so the two cannot disagree.
type pushResult struct {
	Positives   int
	ContentHits int
	PushHits    int
	Blobs       int
	Commits     int
	Negatives   int
	ExtraNeg    int
	// MissedPush names positives found by ScanContent but not via push.
	MissedPush []Case
	// ExtraFindings describes each look-alike finding that only the push
	// path produced.
	ExtraFindings []string
}

// measurePush builds the push fixture over the whole of Build() and counts
// detections both ways.
func measurePush(t *testing.T, s *secrets.Scanner) (*pushFixture, pushResult) {
	t.Helper()
	fx := buildPushFixture(t, Build())
	byBlob := findingsByBlob(t, s, fx.target)

	positives := Positives()
	r := pushResult{
		Positives: len(positives),
		Blobs:     len(fx.target.NewBlobs),
		Commits:   len(fx.target.Commits),
	}
	for _, c := range positives {
		if hasRule(scanCase(t, s, c), c.WantRule) {
			r.ContentHits++
		}
		if hasRule(byBlob[fx.oid[c.Name]], c.WantRule) {
			r.PushHits++
		} else {
			r.MissedPush = append(r.MissedPush, c)
		}
	}
	negatives := Negatives()
	r.Negatives = len(negatives)
	for _, c := range negatives {
		viaPush := detections(byBlob[fx.oid[c.Name]])
		if len(viaPush) > len(detections(scanCase(t, s, c))) {
			r.ExtraNeg++
			for _, f := range viaPush {
				r.ExtraFindings = append(r.ExtraFindings,
					fmt.Sprintf("%-34s %-24s line %d", c.Name, f.RuleID, f.Line))
			}
		}
	}
	return fx, r
}

// TestDetectionThroughPush measures detection over the real push path:
// history spread across many commits, a tip commit that deletes everything,
// blobs enumerated by gitutil.PushedBlobs and read through a shared
// BlobReader. The rate must not fall below the ScanContent rate for the same
// corpus, and look-alikes must stay silent.
func TestDetectionThroughPush(t *testing.T) {
	s := secrets.New(nil)
	fx, r := measurePush(t, s)

	// Guards the premise: the net diff must hide the whole corpus.
	for _, f := range fx.target.Files {
		if strings.HasPrefix(f.Path, "c0") {
			t.Fatalf("net diff unexpectedly contains corpus file %s", f.Path)
		}
	}

	for _, c := range r.MissedPush {
		t.Logf("  MISSED via push %-36s %-24s", c.Name, c.WantRule)
	}
	n := float64(r.Positives)
	contentRate := float64(r.ContentHits) / n
	pushRate := float64(r.PushHits) / n
	t.Logf("ScanContent detection: %d/%d = %.1f%%", r.ContentHits, r.Positives, contentRate*100)
	t.Logf("push-path detection:   %d/%d = %.1f%% (%d commits, %d blobs, net diff %d files)",
		r.PushHits, r.Positives, pushRate*100, r.Commits, r.Blobs, len(fx.target.Files))

	if pushRate < contentRate {
		t.Errorf("push-path detection %.1f%% is below ScanContent detection %.1f%%", pushRate*100, contentRate*100)
	}

	// Negatives: the push path must not add findings ScanContent does not.
	for _, e := range r.ExtraFindings {
		t.Logf("  EXTRA FINDING via push %s", e)
	}
	t.Logf("look-alikes with extra findings via push: %d/%d", r.ExtraNeg, r.Negatives)
	if r.ExtraNeg > maxFalsePositives {
		t.Errorf("%d look-alike(s) produced findings via push that ScanContent did not", r.ExtraNeg)
	}
}
