package web

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/iac"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// ruleLabel is one rule id and its human label, for the live feed.
type ruleLabel struct{ ID, Label string }

// signatureLabels name the signature scanner's rule ids; it keeps no list of
// its own (internal/demo/feed tests that none is missing).
var signatureLabels = []ruleLabel{
	{"commit-signature-invalid", "Invalid commit signature"},
	{"commit-signature-untrusted", "Commit signed by an untrusted key"},
	{"commit-unsigned", "Unsigned commit"},
	{finding.RuleSecretsSkipped, "Secrets scan skipped"},
	{finding.RuleIaCSkipped, "Infrastructure scan skipped"},
	{finding.RuleDepsSkipped, "Dependency scan skipped"},
}

// buildRuleLabels lists the static descriptions of the rule sets compiled into
// this binary: secrets (Description), IaC (Message) and the signature scanner.
// Advisory ids of the dependency scanner are not listed; the feed shows the id.
// It holds nothing that came from a push.
func buildRuleLabels() []ruleLabel {
	var out []ruleLabel
	for _, r := range secrets.DefaultRules {
		out = append(out, ruleLabel{r.ID, r.Description})
	}
	for _, r := range iac.DefaultRules {
		out = append(out, ruleLabel{r.ID, upperFirst(r.Message)})
	}
	return append(out, signatureLabels...)
}

func upperFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if r == utf8.RuneError {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

// The three pushes the landing page offers. These are AWS's own documented
// example values (the access key id and secret access key of AWS's
// documentation); they belong to no account and grant nothing.
const (
	cleanFileContent     = "hello from the demo\n"
	keyIDFileContent     = "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
	secretKeyFileContent = "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
)

// snippet is one copy-paste push on the landing page.
type snippet struct {
	Number  int
	Title   string
	Explain string
	Verdict string // release, hold or block
	Outcome string
	File    string
	Content string // exactly what the file contains
	Branch  string // try/<8 hex>
	Script  string // the complete shell sequence
}

type landingPage struct {
	base
	Repo      string
	PublicURL string
	Snippets  []snippet
	Labels    []ruleLabel
	// FeedRetryMS is the data-retry-ms of the feed list, 0 for none.
	FeedRetryMS int64
}

// snippetSpecs are the static parts of the three snippets.
var snippetSpecs = []struct {
	dir, title, explain, verdict, outcome, file, content string
}{
	{"demo-clean", "A clean file",
		"Nothing in this file looks like a secret.",
		"release",
		"The push is released and appears on the upstream page.",
		"hello.txt", cleanFileContent},
	{"demo-key-id", "AWS's example access key id",
		"This is the access key id from AWS's documentation, AKIAIOSFODNN7EXAMPLE. It is a published example and grants nothing.",
		"hold",
		"The scanner flags an AWS access key id, which the demo policy parks for a decision: it appears under held pushes, where you can approve or reject it.",
		"credentials.txt", keyIDFileContent},
	{"demo-secret-key", "AWS's example secret access key",
		"This is the secret access key from AWS's documentation, written as an assignment. It is a published example and grants nothing.",
		"block",
		"The scanner flags an AWS secret access key, which the demo policy blocks outright: git shows the refusal and nothing is stored or forwarded.",
		"credentials.txt", secretKeyFileContent},
}

// newSnippets builds the three snippets for repo, each with its own random
// try/<8 hex> branch, so two visitors (or two page loads) never collide.
func newSnippets(publicURL, repo string) ([]snippet, error) {
	remote := strings.TrimRight(publicURL, "/") + "/" + repo + ".git"
	used := map[string]bool{}
	out := make([]snippet, 0, len(snippetSpecs))
	for i, sp := range snippetSpecs {
		var suffix string
		for {
			var b [4]byte
			if _, err := rand.Read(b[:]); err != nil {
				return nil, fmt.Errorf("demo web: random branch name: %w", err)
			}
			suffix = hex.EncodeToString(b[:])
			if !used[suffix] {
				used[suffix] = true
				break
			}
		}
		branch := "try/" + suffix
		script := strings.Join([]string{
			"git init " + sp.dir + " && cd " + sp.dir,
			"printf '%s\\n' '" + strings.TrimSuffix(sp.content, "\n") + "' > " + sp.file,
			"git add " + sp.file,
			"git -c user.name=visitor -c user.email=visitor@example.invalid commit -m 'try the demo'",
			"git push " + remote + " HEAD:refs/heads/" + branch,
		}, "\n")
		out = append(out, snippet{
			Number: i + 1, Title: sp.title, Explain: sp.explain, Verdict: sp.verdict, Outcome: sp.outcome,
			File: sp.file, Content: sp.content, Branch: branch, Script: script,
		})
	}
	return out, nil
}

// landing answers GET /: static content, not passed through the response guard
// (it carries the example values on purpose).
func (h *Handler) landing(w http.ResponseWriter, r *http.Request) {
	repos := h.o.Config.DemoRepos() // sorted
	if len(repos) == 0 {
		h.message(w, http.StatusServiceUnavailable, "Not ready", "No demo repository is configured.", "/")
		return
	}
	snips, err := newSnippets(h.o.Config.Demo.PublicURL, repos[0])
	if err != nil {
		h.log.Error("demo landing page", "error", err)
		h.message(w, http.StatusInternalServerError, "Error", "The page could not be rendered.", "/")
		return
	}
	var buf strings.Builder
	page := landingPage{base: h.base("Try it"), Repo: repos[0], PublicURL: h.o.Config.Demo.PublicURL, Snippets: snips, Labels: h.labels, FeedRetryMS: h.o.FeedClientRetry.Milliseconds()}
	if err := h.tmpl.ExecuteTemplate(&buf, "landing.html", page); err != nil {
		h.log.Error("demo landing page", "error", err)
		h.message(w, http.StatusInternalServerError, "Error", "The page could not be rendered.", "/")
		return
	}
	w.Header().Set("Content-Security-Policy", landingCSP)
	h.send(w, http.StatusOK, []byte(buf.String()))
}
