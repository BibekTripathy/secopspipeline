package main

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/BibekTripathy/SecOpsPipeline/internal/baseline"
	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
	"github.com/BibekTripathy/SecOpsPipeline/internal/sarif"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/deps"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/iac"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
	"time"
)

// runScan checks files on disk with the same rules the gateway applies
// to a push.
//
// It exists so the answer to "would this be blocked?" does not require
// pushing and finding out. That makes it useful in a pre-commit hook,
// in CI, and for working out why a policy behaves the way it does --
// and it is how the rules get exercised against this repository itself.
//
// It reads the filesystem rather than a git repository, so it does not
// cover the commit-signature scanner, which needs commits. The dependency
// scanner needs a network, so it runs only with -deps.
func runScan(args []string) error {
	fs := flagSet("scan")
	policyFile := fs.String("policy", "", "policy file to evaluate findings against")
	baselineFile := fs.String("baseline", "", "baseline of accepted findings")
	sarifOut := fs.String("sarif", "", "also write a SARIF report to this path")
	quiet := fs.Bool("quiet", false, "print only the verdict line")
	failOn := fs.String("fail-on", "block", "verdict that makes the scan exit non-zero: block, or hold (hold and block both fail)")
	checkDeps := fs.Bool("deps", false, "also check dependency manifests (package-lock.json, go.mod, requirements.txt) against OSV; needs network access")
	osvEndpoint := fs.String("osv-endpoint", deps.DefaultOSVEndpoint, "OSV API endpoint used by -deps")
	osvTimeout := fs.Duration("osv-timeout", 0, "bound on the -deps OSV query (0 = the scanner's default)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *failOn != "block" && *failOn != "hold" {
		return fmt.Errorf("scan: -fail-on must be block or hold, got %q", *failOn)
	}

	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"."}
	}

	var bl *baseline.Baseline
	if *baselineFile != "" {
		var err error
		if bl, err = baseline.Load(*baselineFile); err != nil {
			return err
		}
	}

	pol := policy.Default()
	if *policyFile != "" {
		var err error
		if pol, err = policy.Load(*policyFile); err != nil {
			return err
		}
	}

	var dc *depsRun
	if *checkDeps {
		dc = newDepsRun(*osvEndpoint, *osvTimeout, pol.Dependencies.MaxFileBytes)
	}

	findings, scanned, err := scanPaths(paths, pol.Secrets, pol.IaC, dc)
	if err != nil {
		return err
	}

	// A failed OSV query is a scanner error, not a clean result: the
	// policy's fail_closed decides, exactly as it does for a push.
	scannerErrors := 0
	if dc != nil {
		depFindings, err := dc.scan(context.Background())
		findings = append(findings, depFindings...)
		if err != nil {
			scannerErrors++
			fmt.Fprintf(os.Stderr, "scan: dependency check failed: %v\n", err)
		}
	}

	var suppressedCount int
	if bl != nil {
		res := bl.Apply(findings, time.Now())
		suppressedCount = len(res.Suppressed)
		findings = res.Reported
	}

	decision := pol.Evaluate(findings, scannerErrors)

	if !*quiet {
		fmt.Print(gateway.Render("(local scan)", fmt.Sprintf("%d file(s)", scanned), findings, decision))
		if suppressedCount > 0 {
			fmt.Printf("  %d finding(s) waived by the baseline\n\n", suppressedCount)
		}
	}

	if *sarifOut != "" {
		f, err := os.Create(*sarifOut)
		if err != nil {
			return fmt.Errorf("create sarif report: %w", err)
		}
		defer f.Close()
		if err := sarif.Write(f, sarif.Build(findings, gateway.Version, map[string]string{
			"verdict": string(decision.Verdict),
			"source":  "local scan",
		})); err != nil {
			return err
		}
		fmt.Printf("wrote %s\n", *sarifOut)
	}

	// A non-zero exit makes this usable as a pre-commit hook or a CI
	// step without any extra glue. The exit status is the same with
	// -quiet and with -sarif: only the verdict and -fail-on decide it.
	if decision.Verdict == policy.Block {
		return fmt.Errorf("%d finding(s) and %d scanner error(s) would block this push", len(findings), scannerErrors)
	}
	if decision.Verdict == policy.Hold && *failOn == "hold" {
		return fmt.Errorf("%d finding(s) and %d scanner error(s) would hold this push for review (-fail-on hold)", len(findings), scannerErrors)
	}
	return nil
}

// depsRun gathers the dependency manifests found while walking, then checks
// them in one OSV query, as the gateway does for a push.
type depsRun struct {
	scanner   *deps.Scanner
	limit     int64
	manifests []deps.Manifest
}

// newDepsRun builds the dependency scanner the way `gateway serve` does:
// the OSV client, the three parsers, and the policy's size limit.
func newDepsRun(endpoint string, timeout time.Duration, maxBytes int64) *depsRun {
	client := deps.NewOSVClient(deps.NewMemoryCache())
	client.Endpoint = endpoint
	s := deps.New(client, deps.GoModParser{}, deps.RequirementsParser{}, deps.NpmLockParser{})
	if timeout > 0 {
		s.Timeout = timeout
	}
	limit := s.MaxManifestBytes
	if maxBytes > 0 {
		limit = maxBytes
	}
	return &depsRun{scanner: s, limit: limit}
}

// add reads a manifest in full, or only notes its size when it is over the
// limit (a truncated lockfile must never be parsed).
func (d *depsRun) add(rel, path string, size int64) error {
	m := deps.Manifest{Path: rel, Size: size}
	if size <= d.limit {
		content, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read %s: %w", rel, err)
		}
		m.Content, m.Size = content, int64(len(content))
	}
	d.manifests = append(d.manifests, m)
	return nil
}

func (d *depsRun) scan(ctx context.Context) ([]finding.Finding, error) {
	fs, err := d.scanner.ScanManifests(ctx, d.manifests, d.limit)
	return stamp(fs, "deps"), err
}

// scanPaths walks the given paths and runs the filesystem-capable
// scanners over each file. A non-nil dc also collects dependency manifests.
func scanPaths(paths []string, sp policy.SecretsPolicy, ip policy.ScannerLimits, dc *depsRun) ([]finding.Finding, int, error) {
	secretsScanner := secrets.New(nil)
	// The same knobs the gateway reads from the repository's policy.
	if sp.MaxFileBytes > 0 {
		secretsScanner.MaxFileBytes = sp.MaxFileBytes
	}
	if sp.SkipGlobs != nil {
		secretsScanner.SkipPaths = sp.SkipGlobs
	}
	iacScanner := iac.New()
	if ip.MaxFileBytes > 0 {
		iacScanner.MaxFileBytes = ip.MaxFileBytes
	}
	ctx := context.Background()

	var out []finding.Finding
	scanned := 0

	for _, root := range paths {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				// Walking .git would scan every object git has ever
				// stored, and node_modules is someone else's code.
				switch d.Name() {
				case ".git", "node_modules", "vendor", "bin":
					return filepath.SkipDir
				}
				return nil
			}

			info, err := d.Info()
			if err != nil {
				return nil
			}

			rel := path
			if r, err := filepath.Rel(".", path); err == nil && !strings.HasPrefix(r, "..") {
				rel = r
			}

			// Read no more than the scanners will look at; each reports the
			// rest as skipped instead of ignoring the file.
			secretsMax := secretsScanner.MaxFileBytes
			kind, isIaC := iac.KindOf(rel)
			readMax := secretsMax
			if isIaC && iacScanner.MaxFileBytes > readMax {
				readMax = iacScanner.MaxFileBytes
			}
			content, err := readPrefix(path, readMax)
			if err != nil {
				return nil
			}
			scanned++

			if dc != nil && dc.scanner.Handles(d.Name()) {
				if err := dc.add(rel, path, info.Size()); err != nil {
					return err
				}
			}

			out = append(out, stamp(secretsScanner.ScanFile(ctx, rel, content[:min(int64(len(content)), secretsMax)], info.Size()), "secrets")...)
			if isIaC {
				iacMax := iacScanner.MaxFileBytes
				out = append(out, stamp(iacScanner.ScanFile(rel, kind, content[:min(int64(len(content)), iacMax)], info.Size(), iacMax), "iac")...)
			}
			return nil
		})
		if err != nil {
			return nil, scanned, fmt.Errorf("walk %s: %w", root, err)
		}
	}
	return out, scanned, nil
}

// readPrefix reads at most max bytes of a file.
func readPrefix(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

// stamp sets the scanner name, which the worker pool would normally do.
func stamp(fs []finding.Finding, name string) []finding.Finding {
	for i := range fs {
		fs[i].Scanner = name
	}
	return fs
}
