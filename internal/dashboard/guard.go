package dashboard

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
)

// withheldMessage is what a client sees instead of a body the guard stopped.
const withheldMessage = "response withheld: it would have contained a credential"

// guard is the last line of defence for redaction. Handlers are written to
// emit only redacted text, but one slip (a new field, a note a reviewer pasted
// a token into, a commit author name) must not become a leak, so every /api/
// response is scanned before any byte reaches the client.
//
// It uses the push path's own secrets scanner with its default rules, so the
// dashboard and the gateway agree on what a credential looks like, and no rule
// is relaxed or duplicated here.
type guard struct {
	scan *gateway.ResponseScanner
	log  *slog.Logger
}

func newGuard(log *slog.Logger) *guard {
	return &guard{scan: gateway.NewResponseScanner(), log: log}
}

// rulesIn returns the ids of the rules that fire on a response body, sorted.
//
// For JSON the scan runs over the decoded string values, one per line, and not
// over the encoded text. Two reasons: JSON escaping (\" and \n) would hide a
// match such as password=\"...\" from line-based rules, and field names are
// fixed by our own code, never data, yet names like "author" or "csrf_token"
// trip the generic-assigned-secret rule when followed by a value of 12+
// characters ("author":"dependabot[bot]"). Scanning values keeps every rule
// at full strength on everything an outsider can influence.
func (g *guard) rulesIn(body []byte) []string {
	text := body
	if vals, ok := jsonStrings(body); ok {
		text = vals
	}
	return g.scan.Rules(text)
}

// rulesInValue answers the same question as rulesIn for one Go value, such as a
// single list item: it is encoded the way it would be sent and handed to
// rulesIn, so an item is judged by exactly the decoded-string logic and the
// exact rules a whole response is. There is no second scanner.
func (g *guard) rulesInValue(v any) []string {
	b, err := json.Marshal(v)
	if err != nil {
		// Unreachable for the plain view structs used here. If it ever
		// happens the item cannot be shown safely, and a rule id that no
		// scanner emits says so without hiding the failure.
		return []string{"dashboard.unencodable"}
	}
	return g.rulesIn(b)
}

// jsonStrings returns every string value in a JSON document, one per line.
func jsonStrings(body []byte) ([]byte, bool) {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return nil, false
	}
	var out bytes.Buffer
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			out.WriteString(x)
			out.WriteByte('\n')
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(v)
	return out.Bytes(), true
}

// wrap buffers the response of next, scans it and either sends it unchanged or
// replaces it with a fixed 500. Headers the handler set (cookies, Allow) are
// kept either way; they carry no response text.
func (g *guard) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gw := &guardWriter{ResponseWriter: w}
		next.ServeHTTP(gw, r)
		if gw.status == 0 {
			return // the handler wrote nothing at all
		}
		if gw.buf.Len() > 0 {
			if ids := g.rulesIn(gw.buf.Bytes()); len(ids) > 0 {
				// Rule ids and the route only: never the match, the body or
				// the path (it carries ids a client chose).
				route := r.Method + " " + r.Pattern
				if r.Pattern == "" {
					route = r.Method + " (unmatched)"
				}
				g.log.Error("dashboard response withheld: it matched a credential rule",
					"rules", strings.Join(ids, ","), "route", route, "status", gw.status)
				body, _ := json.Marshal(map[string]string{"error": withheldMessage})
				w.Header().Set("Content-Type", "application/json")
				w.Header().Del("Content-Length")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write(append(body, '\n'))
				return
			}
		}
		w.WriteHeader(gw.status)
		_, _ = w.Write(gw.buf.Bytes())
	})
}

var fallbackGuard = sync.OnceValue(func() *guard { return newGuard(slog.New(slog.DiscardHandler)) })

// itemGuard is the guard whose scanner judges list items: the server's own,
// which New always sets. The fallback only serves a Server assembled by hand,
// so the per-item check can never be skipped for want of a guard.
func (s *Server) itemGuard() *guard {
	if s.guard != nil {
		return s.guard
	}
	return fallbackGuard()
}

// routeOf names the matched route for logs: the method and pattern, never the
// path (it carries ids a client chose).
func routeOf(r *http.Request) string {
	if r.Pattern == "" {
		return r.Method + " (unmatched)"
	}
	return r.Method + " " + r.Pattern
}

// logWithheld records that one item of a list was replaced by a marker: the
// route, the item's server-generated id and the rule ids, never the value.
func (s *Server) logWithheld(r *http.Request, idKey, id string, rules []string, extra ...any) {
	if s.log == nil {
		return // a Server built without New (tests); New always sets a logger
	}
	args := append([]any{"route", routeOf(r), idKey, id, "rules", strings.Join(rules, ",")}, extra...)
	s.log.Error("dashboard item withheld: it matched a credential rule", args...)
}

// guardWriter holds a response back until the guard has looked at it.
type guardWriter struct {
	http.ResponseWriter
	status int
	buf    bytes.Buffer
}

func (g *guardWriter) WriteHeader(code int) {
	if g.status == 0 {
		g.status = code
	}
}

func (g *guardWriter) Write(b []byte) (int, error) {
	if g.status == 0 {
		g.status = http.StatusOK
	}
	return g.buf.Write(b)
}
