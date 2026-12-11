package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
)

// The local scan used to ignore an IaC file over 1 MiB without a word; it
// must follow the same limits and notices as the gateway.
func TestScanPathsChecksLargeIaCFilesAndReportsCuts(t *testing.T) {
	dir := t.TempDir()
	pad := strings.Repeat("# padding padding padding padding padding\n", 30_000) // ~1.2 MiB
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("Dockerfile", pad+"USER root\n")

	ids := func(fs []finding.Finding) (rules []string, skips int) {
		for _, f := range fs {
			rules = append(rules, f.RuleID)
			if f.RuleID == finding.RuleIaCSkipped {
				skips++
			}
		}
		return
	}

	// Default limit: the 1.2 MiB file is read in full.
	got, _, err := scanPaths([]string{dir}, policy.SecretsPolicy{}, policy.ScannerLimits{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rules, skips := ids(got)
	if skips != 0 || !contains(rules, "docker-user-root") {
		t.Errorf("default limit: rules = %v, want docker-user-root and no skip", rules)
	}

	// A lowered limit cuts it, and the cut is reported.
	got, _, err = scanPaths([]string{dir}, policy.SecretsPolicy{}, policy.ScannerLimits{MaxFileBytes: 64 << 10}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rules, skips = ids(got)
	if skips != 1 || contains(rules, "docker-user-root") {
		t.Errorf("64 KiB limit: rules = %v, want one iac.skipped and no finding past the cut", rules)
	}
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

// scanFixture writes a Dockerfile that trips the docker-user-root rule and a
// policy that maps that rule to the given action. It needs no credential.
func scanFixture(t *testing.T, action string) (dir, policyPath string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM scratch\nUSER root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pol := "version: 1\ndefault: release\nfail_closed: true\nrules:\n" +
		"  - name: root-user\n    scanner: iac\n    rule_id: docker-user-root\n    action: " + action + "\n"
	policyPath = filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(policyPath, []byte(pol), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, policyPath
}

func TestScanFailOn(t *testing.T) {
	cases := []struct {
		name    string
		action  string
		flags   []string
		wantErr string // substring; empty means exit 0
	}{
		{"hold default passes", "hold", nil, ""},
		{"hold explicit block passes", "hold", []string{"-fail-on", "block"}, ""},
		{"hold fail-on hold fails", "hold", []string{"-fail-on", "hold"}, "would hold this push"},
		{"hold fail-on hold quiet fails", "hold", []string{"-quiet", "-fail-on", "hold"}, "would hold this push"},
		{"hold quiet default passes", "hold", []string{"-quiet"}, ""},
		{"block default fails", "block", nil, "would block this push"},
		{"block fail-on hold fails", "block", []string{"-fail-on", "hold"}, "would block this push"},
		{"release default passes", "release", nil, ""},
		{"release fail-on hold passes", "release", []string{"-fail-on", "hold"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, pol := scanFixture(t, tc.action)
			args := append([]string{"-policy", pol}, tc.flags...)
			err := runScan(append(args, dir))
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("want exit 0, got error: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("want error containing %q, got exit 0", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("error = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestScanFailOnRejectsUnknownValue(t *testing.T) {
	// The value is checked before anything is scanned, so a path that does
	// not exist must not change the error.
	err := runScan([]string{"-fail-on", "bogus", filepath.Join(t.TempDir(), "missing")})
	if err == nil || !strings.Contains(err.Error(), "-fail-on must be block or hold") {
		t.Fatalf("error = %v, want a -fail-on usage error", err)
	}
}
