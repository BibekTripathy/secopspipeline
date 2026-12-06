package web

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// maxSubjectRunes is how much of a commit subject the upstream page shows.
const maxSubjectRunes = 72

type upstreamRef struct {
	Ref      string
	SHA      string
	Time     string
	Subject  string
	Initials string
}

type upstreamRepo struct {
	Name      string
	Refs      []upstreamRef
	Truncated bool
	Withheld  int
	Error     string
}

type upstreamPage struct {
	base
	Repos []upstreamRepo
}

// refFormat is the for-each-ref format: fields separated by the ASCII unit
// separator (%1f). The subject is last and read with SplitN, so a stray 0x1f in
// it cannot shift the other fields.
const refFormat = "%(refname)%1f%(objectname)%1f%(committerdate:unix)%1f%(authorname)%1f%(contents:subject)"

// upstream answers GET /demo/upstream.
func (h *Handler) upstream(w http.ResponseWriter, r *http.Request) {
	page := upstreamPage{base: h.base("Upstream")}
	for _, name := range h.o.Config.DemoRepos() {
		repo := upstreamRepo{Name: name}
		refs, truncated, err := h.upstreamRefs(r.Context(), name)
		if err != nil {
			h.log.Error("demo: read upstream refs", "repo", name, "error", err)
			repo.Error = "The upstream could not be read right now."
		}
		repo.Truncated = truncated
		for _, ref := range refs {
			if ids := h.itemRules(ref.Ref, ref.SHA, ref.Time, ref.Subject, ref.Initials); len(ids) > 0 {
				h.log.Error("demo item withheld: it matched a credential rule",
					"route", routeOf(r), "repo", name, "sha", ref.SHA, "rules", join(ids))
				repo.Withheld++
				continue
			}
			repo.Refs = append(repo.Refs, ref)
		}
		page.Repos = append(page.Repos, repo)
	}
	h.render(w, r, http.StatusOK, "upstream.html", page)
}

// upstreamRefs lists refs/heads of a demo repo's local upstream, sorted by name
// and capped at caps.max_upstream_refs. truncated says more existed. Everything
// shown is masked: the ref and subject through secrets.Mask, the author reduced
// to initials of the masked name. An email never leaves git's output: it is not
// in the format.
func (h *Handler) upstreamRefs(ctx context.Context, repo string) ([]upstreamRef, bool, error) {
	path, err := config.LocalRepoPath(h.o.Config.Repos[repo].URL)
	if err != nil {
		return nil, false, err
	}
	limit := h.o.Config.Demo.Caps.MaxUpstreamRefs
	if limit <= 0 {
		limit = 200
	}
	ctx, cancel := context.WithTimeout(ctx, h.o.GitTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "--git-dir="+path, "for-each-ref",
		"--count="+strconv.Itoa(limit+1), "--format="+refFormat, "refs/heads")
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		return nil, false, err
	}
	var refs []upstreamRef
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" {
			continue
		}
		f := strings.SplitN(line, "\x1f", 5)
		if len(f) != 5 {
			continue
		}
		ref := upstreamRef{
			Ref:      gateway.DisplayRef(strings.TrimPrefix(f[0], "refs/heads/")),
			SHA:      gateway.ShortRev(f[1]),
			Subject:  truncateRunes(secrets.Mask(f[4]), maxSubjectRunes),
			Initials: initials(gateway.DisplayAuthor(f[3])),
		}
		if sec, err := strconv.ParseInt(f[2], 10, 64); err == nil {
			ref.Time = time.Unix(sec, 0).UTC().Format("2006-01-02 15:04:05")
		}
		refs = append(refs, ref)
	}
	truncated := len(refs) > limit
	if truncated {
		refs = refs[:limit]
	}
	return refs, truncated, nil
}

func truncateRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// initials is the first letter of up to three words of an already masked name.
// Words that start with anything else (a mask's asterisks) contribute nothing;
// a name that yields nothing shows "?".
func initials(name string) string {
	var out []rune
	for _, word := range strings.Fields(name) {
		for _, c := range word {
			if unicode.IsLetter(c) || unicode.IsDigit(c) {
				out = append(out, unicode.ToUpper(c))
				break
			}
		}
		if len(out) == 3 {
			break
		}
	}
	if len(out) == 0 {
		return "?"
	}
	return string(out)
}
