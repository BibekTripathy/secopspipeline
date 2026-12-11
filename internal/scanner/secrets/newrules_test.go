package secrets

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
)

// Every value in this file is built at run time from a seeded generator, so
// no token-shaped literal is committed (push protection scans this repo).

const (
	tAlnum   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	tURLSafe = tAlnum + "_-"
	tB64     = tAlnum + "+/"
	tUpper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	tDigits  = "0123456789"
	tHex     = "0123456789abcdef"
)

type tgen struct{ r *rand.Rand }

func newTGen() tgen { return tgen{r: rand.New(rand.NewSource(20261211))} }

func (g tgen) pick(alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[g.r.Intn(len(alphabet))]
	}
	return string(b)
}

// newRuleCase is one generated credential, the line it sits in and the rule
// that must report it.
type newRuleCase struct {
	rule   string
	value  string // exactly what the rule's capture group holds
	line   string
	sev    finding.Severity
	fixed  bool // the rule sets its own severity
	lowEnt bool // value is built so that IsHighEntropy is false
}

func newRuleCases() []newRuleCase {
	g := newTGen()
	azure := g.pick(tB64, 86) + "=="
	npm := "npm_" + g.pick(tAlnum, 36)
	pypi := "pypi-" + "AgE" + "IcHlwaS5vcmc" + g.pick(tURLSafe, 120)
	vault := "hvs." + g.pick(tURLSafe, 90)
	twKey := "SK" + g.pick(tHex, 32)
	twKeyLow := "SK" + strings.Repeat("a1", 16)
	twAuth := g.pick(tHex, 32)
	sg := "SG." + g.pick(tURLSafe, 22) + "." + g.pick(tURLSafe, 43)
	slack := "T" + g.pick(tUpper, 9) + "/B" + g.pick(tUpper, 10) + "/" + g.pick(tAlnum, 23) + "q"
	discord := g.pick(tDigits, 18) + "/" + g.pick(tURLSafe, 68)

	return []newRuleCase{
		{rule: "azure-storage-key", value: azure,
			line: "DefaultEndpointsProtocol=https;AccountName=acmeprod;AccountKey=" + azure + ";EndpointSuffix=core.windows.net",
			sev:  finding.SeverityHigh},
		{rule: "npm-token", value: "npm_" + strings.Repeat("a1", 18), line: "//registry.npmjs.org/:_authToken=" + "npm_" + strings.Repeat("a1", 18), sev: finding.SeverityHigh, fixed: true, lowEnt: true},
		{rule: "npm-token", value: npm, line: "//registry.npmjs.org/:_authToken=" + npm, sev: finding.SeverityHigh},
		{rule: "pypi-token", value: pypi, line: "  password = " + pypi, sev: finding.SeverityHigh},
		{rule: "vault-token", value: vault, line: "VAULT_TOKEN=" + vault, sev: finding.SeverityHigh},
		{rule: "twilio-api-key", value: twKey, line: "TWILIO_API_KEY=" + twKey, sev: finding.SeverityHigh, fixed: true},
		{rule: "twilio-api-key", value: twKeyLow, line: "TWILIO_API_KEY=" + twKeyLow, sev: finding.SeverityHigh, fixed: true, lowEnt: true},
		{rule: "twilio-auth-token", value: twAuth, line: "TWILIO_AUTH_TOKEN=" + twAuth, sev: finding.SeverityHigh},
		{rule: "sendgrid-api-key", value: sg, line: "SENDGRID_API_KEY=" + sg, sev: finding.SeverityHigh},
		{rule: "azure-storage-key", value: strings.Repeat("A", 86) + "==",
			line: "AccountKey=" + strings.Repeat("A", 86) + "==", sev: finding.SeverityHigh, fixed: true, lowEnt: true},
		{rule: "pypi-token", value: "pypi-AgEIcHlwaS5vcmc" + strings.Repeat("a1", 30),
			line: "password = pypi-AgEIcHlwaS5vcmc" + strings.Repeat("a1", 30), sev: finding.SeverityHigh, fixed: true, lowEnt: true},
		{rule: "vault-token", value: "hvs." + strings.Repeat("a1", 15),
			line: "VAULT_TOKEN=hvs." + strings.Repeat("a1", 15), sev: finding.SeverityHigh, fixed: true, lowEnt: true},
		{rule: "twilio-auth-token", value: strings.Repeat("a1", 16),
			line: "TWILIO_AUTH_TOKEN=" + strings.Repeat("a1", 16), sev: finding.SeverityHigh, fixed: true, lowEnt: true},
		{rule: "sendgrid-api-key", value: "SG." + strings.Repeat("a1", 11) + "." + strings.Repeat("a", 43),
			line: "SENDGRID_API_KEY=SG." + strings.Repeat("a1", 11) + "." + strings.Repeat("a", 43), sev: finding.SeverityHigh, fixed: true, lowEnt: true},
		{rule: "slack-webhook", value: slack, line: "WEBHOOK_URL = \"https://hooks.slack.com/services/" + slack + "\"", sev: finding.SeverityMedium, fixed: true},
		{rule: "discord-webhook", value: discord, line: `module.exports = { webhook: "https://discord.com/api/webhooks/` + discord + `" };`, sev: finding.SeverityMedium, fixed: true},
	}
}

func findRule(fs []finding.Finding, id string) *finding.Finding {
	for i := range fs {
		if fs[i].RuleID == id {
			return &fs[i]
		}
	}
	return nil
}

func TestNewRulesFindRedactAndMask(t *testing.T) {
	for _, c := range newRuleCases() {
		t.Run(c.rule, func(t *testing.T) {
			f := findRule(scanLine(t, c.line), c.rule)
			if f == nil {
				t.Fatalf("%s not found in %q", c.rule, c.line)
			}
			if f.Redacted != Redact(c.value) {
				t.Errorf("Redacted = %q, want %q", f.Redacted, Redact(c.value))
			}
			if strings.Contains(f.Redacted, c.value) {
				t.Errorf("Redacted contains the raw value")
			}
			masked := Mask(c.line)
			if strings.Contains(masked, c.value) {
				t.Errorf("Mask left the raw value in %q", masked)
			}
			if !strings.Contains(masked, Redact(c.value)) {
				t.Errorf("Mask did not substitute Redact(value): %q", masked)
			}
		})
	}
}

func TestNewRulesSeverity(t *testing.T) {
	for _, c := range newRuleCases() {
		t.Run(c.rule, func(t *testing.T) {
			if c.lowEnt && IsHighEntropy(c.value) {
				t.Fatalf("test value is meant to be low entropy")
			}
			if c.rule == "slack-webhook" || c.rule == "discord-webhook" {
				if !IsHighEntropy(c.value) {
					t.Fatalf("test value is meant to be high entropy")
				}
			}
			f := findRule(scanLine(t, c.line), c.rule)
			if f == nil {
				t.Fatalf("%s not found", c.rule)
			}
			if f.Severity != c.sev {
				t.Errorf("severity = %v, want %v (entropy %.2f)", f.Severity, c.sev, ShannonEntropy(c.value))
			}
		})
	}
}

func TestNewRuleSeverityFieldsAreSet(t *testing.T) {
	want := map[string]finding.Severity{
		"azure-storage-key": finding.SeverityHigh,
		"npm-token":         finding.SeverityHigh,
		"pypi-token":        finding.SeverityHigh,
		"vault-token":       finding.SeverityHigh,
		"twilio-api-key":    finding.SeverityHigh,
		"twilio-auth-token": finding.SeverityHigh,
		"sendgrid-api-key":  finding.SeverityHigh,
		"slack-webhook":     finding.SeverityMedium,
		"discord-webhook":   finding.SeverityMedium,
	}
	got := 0
	for _, r := range DefaultRules {
		if w, ok := want[r.ID]; ok {
			got++
			if r.Severity != w {
				t.Errorf("%s: Severity = %v, want %v", r.ID, r.Severity, w)
			}
		}
	}
	if got != len(want) {
		t.Errorf("found %d of %d new rules", got, len(want))
	}
}

func TestNewRulesIgnoreLookAlikes(t *testing.T) {
	g := newTGen()
	ids := map[string]bool{}
	for _, c := range newRuleCases() {
		ids[c.rule] = true
	}
	lines := []string{
		"npm_config_cache=/home/runner/.npm",
		"pypi-simple==1.6.0",
		"export VAULT_TOKEN=hvs." + strings.Repeat("X", 8),
		"SK " + g.pick(tHex, 32) + "  sku-catalog.csv",
		"SK-" + g.pick(tHex, 32) + "  sku-archive.csv",
		"SK" + strings.Repeat("x", 32),
		`vpc_security_group_ids = ["sg-` + g.pick(tHex, 17) + `"]`,
		"https://hooks.slack.com/services/T" + strings.Repeat("0", 8) + "/B" + strings.Repeat("0", 8) + "/" + strings.Repeat("X", 24),
		"https://discord.com/api/webhooks/{webhook.id}/{webhook.token}",
		"UseDevelopmentStorage=true",
		"AccountKey=<storage-account-key>",
	}
	for _, line := range lines {
		for _, f := range scanLine(t, line) {
			if ids[f.RuleID] {
				t.Errorf("%s fired on look-alike %q", f.RuleID, line)
			}
		}
		if got := Mask(line); got != line {
			t.Errorf("Mask changed look-alike %q to %q", line, got)
		}
	}
}
