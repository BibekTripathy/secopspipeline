// Package secrets detects credentials committed into a push.
//
// Detection is in three layers, in increasing cost and decreasing false
// positive rate:
//
//  1. Pattern rules for credentials with a recognisable shape (AWS keys,
//     GitHub tokens, private key headers).
//  2. Shannon entropy over high-entropy strings in assignment position, for
//     credentials with no fixed shape.
//  3. Verification, where the provider offers a cheap read-only check, to
//     separate a live credential from a rotated or example one.
//
// The layer a finding came from sets its severity, which is what lets a
// policy block live credentials while only holding unverified guesses.
package secrets

import (
	"regexp"
	"strings"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
)

// Rule is one pattern-based detection.
type Rule struct {
	ID          string
	Description string
	// Pattern must have exactly one capture group around the secret itself,
	// so the match can be redacted without losing the surrounding context.
	Pattern *regexp.Regexp
	// Verifiable marks rules whose match can be checked against the
	// provider. See verify.go.
	Verifiable bool

	// Literals is a prefilter: lowercase substrings, at least one of
	// which any matching line must contain. Running the pattern is
	// skipped when none is present.
	//
	// Every entry must be genuinely required by Pattern, or the rule
	// silently stops firing. Extra matches are harmless -- the pattern
	// still decides -- but a missing one is a false negative, which is
	// why TestPrefiltersDoNotHideMatches checks the two against each
	// other over the whole corpus.
	Literals []string

	// Severity, when above SeverityInfo (its zero value), fixes the base
	// severity of every match of the rule instead of the default: medium, raised to high when the entropy layer also
	// fires. Verification can still raise a verified credential to critical.
	Severity finding.Severity

	// Ignore, when set, rejects a match whose captured value has the rule's
	// shape but is not a credential. The scanner and Mask both skip an ignored
	// match and go on to the next match on the same line, so a credential later
	// in the line is still found.
	Ignore func(secret string) bool

	// literals is Literals as bytes, built once by init.
	literals [][]byte
}

// find returns the first match of r in line that Ignore does not reject.
// Without an Ignore it is a single FindStringSubmatch.
func (r *Rule) find(line string) (string, bool) {
	if r.Ignore == nil {
		m := r.Pattern.FindStringSubmatch(line)
		if len(m) < 2 {
			return "", false
		}
		return m[1], true
	}
	for _, m := range r.Pattern.FindAllStringSubmatch(line, -1) {
		if len(m) >= 2 && !r.Ignore(m[1]) {
			return m[1], true
		}
	}
	return "", false
}

// notACredential is generic-assigned-secret's Ignore. It rejects only values
// that have the rule's shape (a long string next to a secret-sounding name)
// but that cannot be a secret:
//
//   - a value starting with "urn:", such as a token-type identifier;
//   - a URL with no userinfo and no query string, such as a token endpoint.
//     A fragment is treated like a query: OAuth implicit-flow tokens travel
//     in the fragment, so any '#' keeps the value reportable;
//   - a placeholder: one repeated character (8 or more) after an optional
//     prefix of up to 4 characters, as in "SK" followed by 32 x's.
//
// Everything else, including a URL carrying credentials or a signed query,
// is still reported.
func notACredential(v string) bool {
	if len(v) >= 4 && strings.EqualFold(v[:4], "urn:") {
		return true
	}
	if urlScheme.MatchString(v) && !strings.ContainsAny(v, "@?#") {
		return true
	}
	for p := 0; p <= 4 && len(v)-p >= 8; p++ {
		c := v[p]
		same := true
		for i := p + 1; i < len(v); i++ {
			if v[i] != c {
				same = false
				break
			}
		}
		if same {
			return true
		}
	}
	return false
}

var urlScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// init precomputes the byte form of every rule's literals and builds the
// default prefilter, so matching a line allocates nothing.
func init() {
	for i := range DefaultRules {
		lits := make([][]byte, len(DefaultRules[i].Literals))
		for j, l := range DefaultRules[i].Literals {
			lits[j] = []byte(l)
		}
		DefaultRules[i].literals = lits
	}
	var err error
	if defaultPrefilter, err = newPrefilter(DefaultRules); err != nil {
		panic("secrets: building default prefilter: " + err.Error())
	}
	defaultEntry = prefilterEntry{n: len(DefaultRules), p: defaultPrefilter}
	if len(DefaultRules) > 0 {
		defaultEntry.first = &DefaultRules[0]
	}
}

// defaultPrefilter is the prefilter for DefaultRules, built by init.
var defaultPrefilter *prefilter

// defaultEntry records the DefaultRules slice defaultPrefilter was built
// for, so a later reassignment of DefaultRules can never be matched with an
// automaton built for different rules.
var defaultEntry prefilterEntry

// DefaultRules is the built-in rule set.
//
// Each rule is anchored on a provider-specific prefix rather than a generic
// "looks like a key" shape: a rule that fires on anything long and random
// trains people to ignore the scanner.
var DefaultRules = []Rule{
	{
		ID:          "aws-access-key-id",
		Description: "AWS access key id",
		Pattern:     regexp.MustCompile(`\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b`),
		Literals:    []string{"akia", "asia", "abia", "acca"},
		Verifiable:  true,
	},
	{
		ID:          "aws-secret-access-key",
		Description: "AWS secret access key",
		Pattern:     regexp.MustCompile(`(?i)aws[_.-]?secret[_.-]?access[_.-]?key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?`),
		Literals:    []string{"aws"},
	},
	{
		ID:          "github-token",
		Description: "GitHub personal access, OAuth or app token",
		Pattern:     regexp.MustCompile(`\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36})\b`),
		Literals:    []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"},
		Verifiable:  true,
	},
	{
		ID:          "gateway-token",
		Description: "Commit Quarantine Gateway access token",
		Pattern:     regexp.MustCompile(`\b(sqg_[A-Za-z0-9_-]{43})\b`),
		Literals:    []string{"sqg_"},
		Verifiable:  true,
	},
	{
		ID:          "slack-token",
		Description: "Slack API token",
		Pattern:     regexp.MustCompile(`\b(xox[abprs]-[0-9A-Za-z-]{10,72})\b`),
		Literals:    []string{"xox"},
		Verifiable:  true,
	},
	{
		ID:          "stripe-secret-key",
		Description: "Stripe secret key",
		Pattern:     regexp.MustCompile(`\b((?:sk|rk)_(?:live|test)_[0-9A-Za-z]{24,99})\b`),
		Literals:    []string{"sk_live_", "sk_test_", "rk_live_", "rk_test_"},
		Verifiable:  true,
	},
	{
		ID:          "google-api-key",
		Description: "Google API key",
		Pattern:     regexp.MustCompile(`\b(AIza[0-9A-Za-z_-]{35})\b`),
		Literals:    []string{"aiza"},
	},
	{
		ID:          "private-key",
		Description: "Private key material",
		Pattern:     regexp.MustCompile(`(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)`),
		Literals:    []string{"private key"},
	},
	{
		ID:          "jwt",
		Description: "JSON Web Token",
		Pattern:     regexp.MustCompile(`\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b`),
		Literals:    []string{"eyj"},
	},
	{
		// The three awkward parts, each found by a corpus case:
		//   [a-z0-9_.-]*  a suffix after the keyword, as in SECRET_KEY
		//   ["']?         the closing quote of a JSON key, as in "api_key":
		//   {12,}         a length floor, so "changeme" and "none" are
		//                 placeholders rather than findings
		ID:          "generic-assigned-secret",
		Description: "Credential-looking value assigned to a secret-named variable",
		Pattern:     regexp.MustCompile(`(?i)(?:password|passwd|pwd|secret|token|api[_.-]?key|auth|credential)[a-z0-9_.-]*["']?\s*[:=]\s*["']([^"'\s]{12,})["']`),
		Ignore:      notACredential,
		Literals: []string{
			"password", "passwd", "pwd", "secret", "token", "auth", "credential",
			"apikey", "api_key", "api-key", "api.key",
		},
	},
	{
		// The six rules below that fix a high severity (azure-storage-key,
		// npm-token, pypi-token, vault-token, twilio-auth-token,
		// sendgrid-api-key) do so because a prefix- or name-anchored token is
		// a credential whatever its entropy, and a real npm token falls under
		// the entropy threshold about 1.4% of the time, so the default would
		// sometimes only hold it.
		ID:          "azure-storage-key",
		Description: "Azure Storage account key",
		Pattern:     regexp.MustCompile(`(?i)AccountKey=([A-Za-z0-9+/]{86}==)`),
		Literals:    []string{"accountkey="},
		// Also reports the Azurite emulator's published key, as
		// aws-access-key-id reports AWS's documented example key: accept it
		// with a baseline entry.
		Severity: finding.SeverityHigh,
	},
	{
		ID:          "npm-token",
		Description: "npm access token",
		Pattern:     regexp.MustCompile(`\b(npm_[A-Za-z0-9]{36})\b`),
		Literals:    []string{"npm_"},
		Severity:    finding.SeverityHigh,
	},
	{
		// The fixed base64 header of a pypi.org or test.pypi.org macaroon.
		ID:          "pypi-token",
		Description: "PyPI API token",
		Pattern:     regexp.MustCompile(`\b(pypi-AgE(?:IcHlwaS5vcmc|NdGVzdC5weXBpLm9yZw)[A-Za-z0-9_-]{50,})`),
		Literals:    []string{"pypi-age"},
		Severity:    finding.SeverityHigh,
	},
	{
		ID:          "vault-token",
		Description: "HashiCorp Vault token",
		Pattern:     regexp.MustCompile(`\b(hv[sbr]\.[A-Za-z0-9_-]{24,})`),
		Literals:    []string{"hvs.", "hvb.", "hvr."},
		Severity:    finding.SeverityHigh,
	},
	{
		// The prefilter matches literals against the ASCII-lowercased line,
		// so it cannot hold a case-sensitive "SK": the literal is "sk" and
		// the case-sensitive check is in the pattern (uppercase SK, lowercase
		// hex, word boundaries both sides).
		//
		// The SID is an identifier, but its secret half has no recognisable
		// shape, so the SID is the one detectable sign of a leaked key pair:
		// hence a fixed high.
		ID:          "twilio-api-key",
		Description: "Twilio API key SID",
		Pattern:     regexp.MustCompile(`\b(SK[0-9a-f]{32})\b`),
		Literals:    []string{"sk"},
		Severity:    finding.SeverityHigh,
	},
	{
		// Anchored on the variable name, like aws-secret-access-key, because
		// the token itself is 32 bare hex characters.
		ID:          "twilio-auth-token",
		Description: "Twilio auth token",
		Pattern:     regexp.MustCompile(`(?i)twilio[_.-]?auth[_.-]?token["']?\s*[:=]\s*["']?([0-9a-f]{32})\b`),
		Literals:    []string{"twilio"},
		Severity:    finding.SeverityHigh,
	},
	{
		ID:          "sendgrid-api-key",
		Description: "SendGrid API key",
		Pattern:     regexp.MustCompile(`\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b`),
		Literals:    []string{"sg."},
		Severity:    finding.SeverityHigh,
	},
	{
		// The secret segment must contain a lowercase letter, which keeps
		// Slack's documented all-X placeholder silent (a real 24-character
		// segment lacks one with probability about 1e-6).
		//
		// Fixed medium: a webhook can post into one channel; it cannot read
		// anything.
		ID:          "slack-webhook",
		Description: "Slack incoming webhook URL",
		Pattern:     regexp.MustCompile(`hooks\.slack\.com/services/(T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Z0-9]*[a-z][A-Za-z0-9]*)`),
		Literals:    []string{"hooks.slack.com/services/"},
		Severity:    finding.SeverityMedium,
	},
	{
		// Fixed medium, like slack-webhook: it can post into one channel and
		// read nothing.
		ID:          "discord-webhook",
		Description: "Discord webhook URL",
		Pattern:     regexp.MustCompile(`discord(?:app)?\.com/api/webhooks/([0-9]{17,20}/[A-Za-z0-9_-]{60,80})`),
		Literals:    []string{"discord.com/api/webhooks/", "discordapp.com/api/webhooks/"},
		Severity:    finding.SeverityMedium,
	},
}
