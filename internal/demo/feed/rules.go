package feed

import (
	"regexp"
	"sync"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/iac"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// signatureRules are the rule ids internal/scanner/signature emits. They are
// string literals there (no exported list exists), so a test runs that
// scanner and fails if it ever emits an id missing from this list.
var signatureRules = []string{
	"commit-signature-invalid",
	"commit-signature-untrusted",
	"commit-unsigned",
}

// skipRules are the "<scanner>.skipped" notices the scanners emit
// (finding.NewSkip and the secrets scanner's own notice).
var skipRules = []string{
	finding.RuleSecretsSkipped,
	finding.RuleIaCSkipped,
	finding.RuleDepsSkipped,
}

// Advisory ids: the deps scanner's rule id is the OSV advisory id, so it is
// not a fixed list. Only these strict shapes are allowed; anything else the
// advisory database might hand back is dropped.
var advisoryRes = []*regexp.Regexp{
	regexp.MustCompile(`^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$`),
	regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`),
	regexp.MustCompile(`^GO-[0-9]{4}-[0-9]{4,6}$`),
	regexp.MustCompile(`^PYSEC-[0-9]{4}-[0-9]{1,6}$`),
}

var fixedRules = sync.OnceValue(func() map[string]bool {
	m := map[string]bool{}
	for _, r := range secrets.DefaultRules {
		m[r.ID] = true
	}
	for _, r := range iac.DefaultRules {
		m[r.ID] = true
	}
	for _, id := range signatureRules {
		m[id] = true
	}
	for _, id := range skipRules {
		m[id] = true
	}
	return m
})

// KnownRuleID reports whether id is a rule id the scanners compiled into this
// binary can emit: the secrets and IaC default rules, the signature scanner's
// ids, the skip notices, and advisory ids of a strictly known shape.
func KnownRuleID(id string) bool {
	if fixedRules()[id] {
		return true
	}
	for _, re := range advisoryRes {
		if re.MatchString(id) {
			return true
		}
	}
	return false
}

// severities is the finding severity enum, by name.
var severities = sync.OnceValue(func() map[string]bool {
	m := map[string]bool{}
	for s := finding.SeverityInfo; s <= finding.SeverityCritical; s++ {
		m[s.String()] = true
	}
	return m
})
