package redteam

import (
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// TestNewRuleSeverityAndVerdict pins the severity of the nine rules added for
// Azure, npm, PyPI, Vault, Twilio, SendGrid, Slack and Discord, and what the
// example policy does with it: high blocks, medium holds.
func TestNewRuleSeverityAndVerdict(t *testing.T) {
	pol, err := policy.Load("../../configs/policy.example.yaml")
	if err != nil {
		t.Fatalf("load example policy: %v", err)
	}

	type want struct {
		sev     finding.Severity
		verdict policy.Verdict
	}
	high := want{finding.SeverityHigh, policy.Block}
	medium := want{finding.SeverityMedium, policy.Hold}
	wants := map[string]want{
		"azure-storage-conn-string-in-appsettings": high,
		"azure-storage-conn-string-in-dotenv":      high,
		"npm-token-in-npmrc":                       high,
		"npm-token-in-ci-env":                      high,
		"pypi-token-in-pypirc":                     high,
		"vault-token-in-dotenv":                    high,
		"twilio-api-key-in-dotenv":                 high,
		"twilio-sid-and-auth-token-in-dotenv":      high,
		"sendgrid-key-in-dotenv":                   high,
		"sendgrid-key-in-js":                       high,
		"slack-webhook-in-workflow":                medium,
		"slack-webhook-in-python":                  medium,
		"discord-webhook-in-js":                    medium,
	}

	s := secrets.New(nil)
	seen := 0
	for _, c := range Positives() {
		w, ok := wants[c.Name]
		if !ok {
			continue
		}
		seen++
		fs := detections(scanCase(t, s, c))

		var got *finding.Finding
		for i := range fs {
			if fs[i].RuleID == c.WantRule && fs[i].Line == c.WantLine {
				got = &fs[i]
				break
			}
		}
		if got == nil {
			t.Errorf("%s: no %s finding on line %d", c.Name, c.WantRule, c.WantLine)
			continue
		}
		if got.Severity != w.sev {
			t.Errorf("%s: %s severity = %v, want %v", c.Name, c.WantRule, got.Severity, w.sev)
		}

		// The scanner pool stamps Scanner in the gateway; Scan called
		// directly does not, so the stamp is applied here.
		stamped := append([]finding.Finding(nil), fs...)
		for i := range stamped {
			stamped[i].Scanner = "secrets"
		}
		verdict := pol.Evaluate(stamped, 0).Verdict
		if verdict != w.verdict {
			t.Errorf("%s: verdict = %s, want %s", c.Name, verdict, w.verdict)
		}
		t.Logf("%-20s %-8s %-6s (%s)", c.WantRule, got.Severity, verdict, c.Name)
	}
	if seen != len(wants) {
		t.Errorf("found %d of %d expected cases in the main corpus", seen, len(wants))
	}
}
