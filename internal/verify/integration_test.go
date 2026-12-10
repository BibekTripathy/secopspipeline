package verify

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gitutil"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

const (
	itAWSID  = "AKIAIOSFODNN7EXAMPLE"
	itAWSSec = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	itGH     = "ghp_a8Zk2Qx9Lm4Pw7Rt1Vb6Nc3Yd5Fg0HjKsXeQ"
)

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	// Ignore the developer's global and system git config (commit.gpgsign etc.), so the test is hermetic.
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=d@example.com",
		"GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=d@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func push(t *testing.T, files map[string]string) *scanner.Target {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}
	dir := t.TempDir()
	git(t, dir, "init", "--quiet")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", ".")
	git(t, dir, "commit", "--quiet", "-m", "plain message")
	head := git(t, dir, "rev-parse", "HEAD")
	tg := &scanner.Target{Repo: "acme/api", Git: gitutil.At(dir), Ref: "refs/heads/main", NewRev: head,
		Commits: []gitutil.Commit{{Hash: head}}}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	tmp := t.TempDir()
	for i, n := range names {
		p := filepath.Join(tmp, fmt.Sprint(i))
		if err := os.WriteFile(p, []byte(files[n]), 0o644); err != nil {
			t.Fatal(err)
		}
		tg.Files = append(tg.Files, gitutil.ChangedFile{Path: n, Status: "A", Blob: git(t, dir, "hash-object", "-w", p)})
	}
	return tg
}

func awsProvider(fn func(secrets.Candidate) (finding.Verification, error)) *FakeProvider {
	return &FakeProvider{
		ProviderName: "aws", Rules: []string{"aws-access-key-id"}, NeedRules: []string{"aws-secret-access-key"},
		Fn: func(_ context.Context, c secrets.Candidate) (finding.Verification, error) { return fn(c) },
	}
}

func find(fs []finding.Finding, file, rule string) *finding.Finding {
	for i := range fs {
		if fs[i].File == file && fs[i].RuleID == rule {
			return &fs[i]
		}
	}
	return nil
}

func TestAWSSecretKeyFindingInheritsItsPairsStatus(t *testing.T) {
	files := map[string]string{
		"both.env": "aws_access_key_id = " + itAWSID + "\naws_secret_access_key = \"" + itAWSSec + "\"\n",
		"id-only":  "key = " + itAWSID + "\n",
		"sec-only": "aws_secret_access_key = \"" + itAWSSec + "\"\n",
	}
	for _, tc := range []struct {
		name   string
		st     finding.Verification
		err    error
		status finding.Verification
		reason string
		sev    finding.Severity
	}{
		{"verified", finding.VerificationVerified, nil, finding.VerificationVerified, secrets.VerifyProvider, finding.SeverityCritical},
		{"unverified", finding.VerificationUnverified, nil, finding.VerificationUnverified, secrets.VerifyProvider, finding.SeverityHigh},
		{"error", finding.VerificationUnknown, fmt.Errorf("x"), finding.VerificationUnknown, secrets.VerifyError, finding.SeverityHigh},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := awsProvider(func(secrets.Candidate) (finding.Verification, error) { return tc.st, tc.err })
			s := secrets.New(NewEngine([]Provider{p}, Options{}))
			fs, err := s.Scan(context.Background(), push(t, files))
			if err != nil {
				t.Fatal(err)
			}
			id, sec := find(fs, "both.env", "aws-access-key-id"), find(fs, "both.env", "aws-secret-access-key")
			if id == nil || sec == nil {
				t.Fatalf("findings = %+v", fs)
			}
			for _, f := range []*finding.Finding{id, sec} {
				if f.Verification != tc.status || f.Metadata[secrets.MetaVerificationReason] != tc.reason {
					t.Errorf("%s: %q/%q, want %q/%q", f.RuleID, f.Verification, f.Metadata[secrets.MetaVerificationReason], tc.status, tc.reason)
				}
			}
			if tc.status == finding.VerificationVerified && (id.Severity != finding.SeverityCritical || sec.Severity != finding.SeverityCritical) {
				t.Errorf("severities %v %v, want critical", id.Severity, sec.Severity)
			}
			if tc.status != finding.VerificationVerified && sec.Severity == finding.SeverityCritical {
				t.Error("an unverified pair was raised")
			}

			// The key id in a blob with no secret key is missing_pair, never called.
			lone := find(fs, "id-only", "aws-access-key-id")
			if lone == nil || lone.Verification != finding.VerificationUnknown || lone.Metadata[secrets.MetaVerificationReason] != secrets.VerifyMissingPair {
				t.Errorf("lone key id = %+v", lone)
			}
			// A secret key with no key id in its blob keeps its own answer: no provider handles it.
			orphan := find(fs, "sec-only", "aws-secret-access-key")
			if orphan == nil || orphan.Verification != finding.VerificationUnknown || orphan.Metadata[secrets.MetaVerificationReason] != secrets.VerifyNoProvider {
				t.Errorf("orphan secret key = %+v", orphan)
			}
			if p.Calls() != 1 {
				t.Errorf("provider calls = %d, want 1 (the paired key id only)", p.Calls())
			}
			// The pair is what the provider saw; the raw secrets stayed out of the findings.
			for _, f := range fs {
				if strings.Contains(fmt.Sprintf("%+v", f), itAWSSec) || strings.Contains(fmt.Sprintf("%+v", f), itAWSID) {
					t.Errorf("finding carries a raw secret: %+v", f)
				}
			}
		})
	}
}

func TestDuplicateSecretAcrossFilesIsOneCallAndCachedForTheNextPush(t *testing.T) {
	files := map[string]string{}
	for i := 0; i < 5; i++ {
		files[fmt.Sprintf("f%d.txt", i)] = "t := \"" + itGH + "\"\n"
	}
	p := &FakeProvider{Rules: []string{"github-token"}, Fn: answer(finding.VerificationVerified)}
	s := secrets.New(NewEngine([]Provider{p}, Options{}))

	fs, err := s.Scan(context.Background(), push(t, files))
	if err != nil {
		t.Fatal(err)
	}
	if p.Calls() != 1 || len(fs) != 5 {
		t.Fatalf("calls=%d findings=%d, want 1 and 5", p.Calls(), len(fs))
	}
	for _, f := range fs {
		if f.Verification != finding.VerificationVerified || f.Severity != finding.SeverityCritical {
			t.Errorf("%+v", f)
		}
	}
	fs, _ = s.Scan(context.Background(), push(t, files))
	if p.Calls() != 1 {
		t.Errorf("second push made %d calls in total, want the cache to serve it", p.Calls())
	}
	if fs[0].Metadata[secrets.MetaVerificationReason] != secrets.VerifyCached {
		t.Errorf("second push reason = %q, want cached", fs[0].Metadata[secrets.MetaVerificationReason])
	}
}

func TestScanContentNeverCallsTheEngine(t *testing.T) {
	p := &FakeProvider{Rules: []string{"github-token"}}
	s := secrets.New(NewEngine([]Provider{p}, Options{}))
	fs := s.ScanContent(context.Background(), "a.go", []byte(`t := "`+itGH+`"`))
	if len(fs) != 1 || p.Calls() != 0 {
		t.Fatalf("findings=%d calls=%d", len(fs), p.Calls())
	}
	if fs[0].Verification != finding.VerificationUnknown || fs[0].Metadata[secrets.MetaVerificationReason] != secrets.VerifyDisabled {
		t.Errorf("%+v", fs[0])
	}
}

func TestConcurrentScansShareOneEngine(t *testing.T) {
	p := &FakeProvider{Rules: []string{"github-token"}, Fn: answer(finding.VerificationUnverified)}
	s := secrets.New(NewEngine([]Provider{p}, Options{Rate: 100000, Burst: 100000, MaxCallsPerPush: 100000}))
	tgs := make([]*scanner.Target, 8)
	for i := range tgs { // built up front: t.Fatal must not run off the test goroutine
		tgs[i] = push(t, map[string]string{
			"a.txt": "t := \"" + itGH + "\"\n",
			"b.txt": fmt.Sprintf("t := \"ghp_%036d\"\n", i),
		})
	}
	var wg sync.WaitGroup
	for _, tg := range tgs {
		wg.Add(1)
		go func(tg *scanner.Target) {
			defer wg.Done()
			for i := 0; i < 3; i++ {
				fs, err := s.Scan(context.Background(), tg)
				if err != nil || len(fs) != 2 {
					t.Errorf("scan: %v %+v", err, fs)
					return
				}
				for _, f := range fs {
					if f.Verification != finding.VerificationUnverified {
						t.Errorf("%+v", f)
					}
				}
			}
		}(tg)
	}
	wg.Wait()
}
