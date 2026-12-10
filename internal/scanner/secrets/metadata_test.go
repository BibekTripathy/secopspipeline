package secrets

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gitutil"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner"
)

const (
	metaAWSKey    = "AKIAIOSFODNN7EXAMPLE"
	metaAWSMasked = "AKIA************MPLE"
	metaGHToken   = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
)

func TestMask(t *testing.T) {
	ghMasked := Redact(metaGHToken)
	tests := []struct{ name, in, want string }{
		{"no secret", "refs/heads/feature/login", "refs/heads/feature/login"},
		{"empty", "", ""},
		{"one secret", "release/" + metaAWSKey, "release/" + metaAWSMasked},
		{"multiple secrets in one string", metaAWSKey + " and " + metaGHToken + " and " + metaAWSKey,
			metaAWSMasked + " and " + ghMasked + " and " + metaAWSMasked},
		{"context kept", "Dev <" + metaGHToken + "@example.com>", "Dev <" + ghMasked + "@example.com>"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Mask(tc.in)
			if got != tc.want {
				t.Errorf("Mask(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if again := Mask(got); again != got {
				t.Errorf("Mask is not idempotent: %q -> %q", got, again)
			}
		})
	}
}

func TestMaskIsIdempotentOnAlreadyMaskedText(t *testing.T) {
	for _, in := range []string{
		metaAWSMasked, "release/" + metaAWSMasked, Redact(metaGHToken), `password = "` + Redact("hunter2hunter2xyz") + `"`,
	} {
		if got := Mask(in); got != in {
			t.Errorf("Mask(%q) = %q, want it unchanged", in, got)
		}
	}
}

func TestMaskAgreesWithTheScanner(t *testing.T) {
	// Whatever a scan reports in a string, Mask hides; and the finding's
	// own excerpt is the same masked form.
	for _, in := range []string{
		"refs/heads/hotfix/" + metaGHToken,
		`api_key = "abcdefghijklmnop1234"`,
		"-----BEGIN RSA PRIVATE KEY-----",
	} {
		found := New(nil).ScanContent(context.Background(), "x", []byte(in))
		if len(found) == 0 {
			t.Fatalf("scanner found nothing in %q", in)
		}
		masked := Mask(in)
		if masked == in {
			t.Errorf("Mask left %q unchanged", in)
		}
		for _, f := range found {
			if !strings.Contains(masked, f.Redacted) {
				t.Errorf("masked %q does not carry the finding's excerpt %q", masked, f.Redacted)
			}
		}
		// Provider-shaped credentials do not match again once masked. (The
		// generic assignment rule can: a masked value is still a long
		// unquoted run, which is all that rule asks for.)
		for _, again := range New(nil).ScanContent(context.Background(), "x", []byte(masked)) {
			if again.RuleID != "generic-assigned-secret" {
				t.Errorf("masked text %q still produces %s", masked, again.RuleID)
			}
		}
	}
}

func TestMaskHidesBase64EncodedCredentials(t *testing.T) {
	// base64 of `aws_secret_access_key = "<40 chars>"`-free simple form:
	// "token=ghp_..." encoded, as the scanner decodes runs on a line.
	enc := "dG9rZW4gPSAiZ2hwXzEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5eiI="
	if len(New(nil).ScanContent(context.Background(), "x", []byte(enc))) == 0 {
		t.Skip("scanner does not decode this run; nothing to compare against")
	}
	got := Mask("branch " + enc)
	if strings.Contains(got, enc) {
		t.Errorf("Mask left the encoded credential: %q", got)
	}
}

// ---- scanning ref names, authors, committers, tags --------------------------

func gitIn(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	// Ignore the developer's global and system git config (commit.gpgsign etc.), so the test is hermetic.
	cmd.Env = append(os.Environ(), append([]string{"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}, env...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func target(t *testing.T, ref string, author, committer string) (*scanner.Target, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}
	dir := t.TempDir()
	gitIn(t, dir, nil, "init", "--quiet")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, dir, nil, "add", ".")
	gitIn(t, dir, []string{
		"GIT_AUTHOR_NAME=" + author, "GIT_AUTHOR_EMAIL=dev@example.com",
		"GIT_COMMITTER_NAME=" + committer, "GIT_COMMITTER_EMAIL=dev@example.com",
	}, "commit", "--quiet", "-m", "plain message")
	head := gitIn(t, dir, nil, "rev-parse", "HEAD")
	// Hand-built: the commit is on a ref already, so NewCommits would list none.
	return &scanner.Target{Repo: "acme/api", Git: gitutil.At(dir), Ref: ref, NewRev: head,
		Commits: []gitutil.Commit{{Hash: head}}}, head
}

func scanTarget(t *testing.T, tg *scanner.Target) []finding.Finding {
	t.Helper()
	fs, err := New(nil).Scan(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

// noRaw fails if any attribution or text field of a finding holds secret.
func noRaw(t *testing.T, fs []finding.Finding, secret string) {
	t.Helper()
	for _, f := range fs {
		for _, v := range []string{f.File, f.Commit, f.Message, f.Redacted, f.RuleID} {
			if strings.Contains(v, secret) {
				t.Errorf("finding carries the raw secret: %+v", f)
			}
		}
		for k, v := range f.Metadata {
			if strings.Contains(v, secret) || strings.Contains(k, secret) {
				t.Errorf("finding metadata carries the raw secret: %+v", f)
			}
		}
	}
}

func byFile(fs []finding.Finding, prefix string) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		if strings.HasPrefix(f.File, prefix) {
			out = append(out, f)
		}
	}
	return out
}

func TestRefNameSecretIsAFinding(t *testing.T) {
	tg, _ := target(t, "refs/heads/release/"+metaAWSKey, "Dev", "Dev")
	fs := scanTarget(t, tg)
	got := byFile(fs, "ref:")
	if len(got) != 1 {
		t.Fatalf("got %d ref findings, want 1: %+v", len(got), fs)
	}
	f := got[0]
	if f.RuleID != "aws-access-key-id" {
		t.Errorf("rule = %q", f.RuleID)
	}
	if f.File != "ref:refs/heads/release/"+metaAWSMasked {
		t.Errorf("File = %q, want the masked ref", f.File)
	}
	if f.Redacted != metaAWSMasked {
		t.Errorf("Redacted = %q, want %q", f.Redacted, metaAWSMasked)
	}
	if f.Line != 0 {
		t.Errorf("Line = %d, want 0 for a ref", f.Line)
	}
	if f.Severity < finding.SeverityMedium {
		t.Errorf("severity = %v", f.Severity)
	}
	noRaw(t, fs, metaAWSKey)
}

func TestCleanRefAndIdentitiesProduceNoFindings(t *testing.T) {
	tg, _ := target(t, "refs/heads/feature/login", "Alice Example", "Bob Builder")
	if fs := scanTarget(t, tg); len(fs) != 0 {
		t.Errorf("findings on clean metadata: %+v", fs)
	}
}

func TestAuthorAndCommitterSecretsAreFindings(t *testing.T) {
	tg, head := target(t, "refs/heads/main", "dev "+metaGHToken, "CI "+metaAWSKey)
	fs := scanTarget(t, tg)

	a := byFile(fs, "author:")
	if len(a) != 1 || a[0].File != "author:"+head || a[0].Commit != head || a[0].RuleID != "github-token" {
		t.Fatalf("author findings = %+v", a)
	}
	if a[0].Redacted != Redact(metaGHToken) {
		t.Errorf("author Redacted = %q", a[0].Redacted)
	}
	c := byFile(fs, "committer:")
	if len(c) != 1 || c[0].File != "committer:"+head || c[0].Commit != head || c[0].RuleID != "aws-access-key-id" {
		t.Fatalf("committer findings = %+v", c)
	}
	// The message is clean, so the subject-withholding "commit:" form is not used.
	if m := byFile(fs, "commit:"); len(m) != 0 {
		t.Errorf("unexpected commit-message findings: %+v", m)
	}
	noRaw(t, fs, metaGHToken)
	noRaw(t, fs, metaAWSKey)
}

func TestAnnotatedTagTaggerAndMessageAreScanned(t *testing.T) {
	tg, head := target(t, "refs/tags/v1", "Dev", "Dev")
	dir := tg.Git.Path
	gitIn(t, dir, []string{
		"GIT_COMMITTER_NAME=rel " + metaGHToken, "GIT_COMMITTER_EMAIL=rel@example.com",
	}, "tag", "-a", "v1", "-m", "release notes "+metaAWSKey, head)
	tagOID := gitIn(t, dir, nil, "rev-parse", "v1")
	tags, err := gitutil.PushedTags(context.Background(), tg.Git, tagOID)
	if err != nil {
		t.Fatal(err)
	}
	if len(tags) != 1 || tags[0].Hash != tagOID {
		t.Fatalf("tags = %+v", tags)
	}
	tg.NewRev, tg.Tags = tagOID, tags

	fs := scanTarget(t, tg)
	if got := byFile(fs, "tagger:"+tagOID); len(got) != 1 || got[0].RuleID != "github-token" {
		t.Errorf("tagger findings = %+v", got)
	}
	if got := byFile(fs, "tag:"+tagOID); len(got) != 1 || got[0].RuleID != "aws-access-key-id" {
		t.Errorf("tag message findings = %+v", got)
	}
	noRaw(t, fs, metaGHToken)
	noRaw(t, fs, metaAWSKey)
}

func TestMetadataFindingsAreNotSkippedWithoutAnIdentity(t *testing.T) {
	// A hand-built target with no commits and no ref scans only files.
	if fs := scanTarget(t, &scanner.Target{}); len(fs) != 0 {
		t.Errorf("findings = %+v", fs)
	}
}

func TestDeletionOfASecretNamedRefIsNotScanned(t *testing.T) {
	tg := &scanner.Target{Ref: "refs/heads/release/" + metaAWSKey, OldRev: strings.Repeat("a", 40), NewRev: gitutil.ZeroOID}
	if fs := scanTarget(t, tg); len(fs) != 0 {
		t.Errorf("a deletion produced findings: %+v", fs)
	}
	tg.NewRev = strings.Repeat("b", 40)
	if fs := scanTarget(t, tg); len(byFile(fs, "ref:")) != 1 {
		t.Errorf("the same ref pushed normally must still be a finding: %+v", fs)
	}
}
