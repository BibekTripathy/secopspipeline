package secrets

import (
	"fmt"
	"strings"
	"testing"
)

// The line sets below contain no credential-shaped strings: literals appear
// only as prose or identifiers, never as a value a rule would match.

var benchSourceLines = []string{
	`package server`,
	`import ("context"; "net/http"; "time")`,
	`// Handler serves the review queue.`,
	`func (s *Server) handlePush(w http.ResponseWriter, r *http.Request) {`,
	`	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)`,
	`	defer cancel()`,
	`	if err := s.scan(ctx, r.Body); err != nil {`,
	`		http.Error(w, err.Error(), http.StatusBadGateway)`,
	`		return`,
	`	}`,
	`	tokenCount := len(s.tokens)`,
	`	authHeader := r.Header.Get("Authorization")`,
	`	if authHeader == "" { s.metrics.unauthenticated.Inc() }`,
	`	secretName := cfg.SecretName // name only, resolved at runtime`,
	`	passwordPolicy := loadPolicy(cfg.PasswordPolicyPath)`,
	`	log.Printf("push accepted: %d files, %d bytes", n, size)`,
	`}`,
	`services:`,
	`  gateway:`,
	`    image: example/gateway:latest`,
	`    ports: ["8080:8080"]`,
	`    environment:`,
	`      - LOG_LEVEL=info`,
	`      - AUTH_MODE=oidc`,
	`    healthcheck:`,
	`      test: ["CMD", "wget", "-q", "-O-", "http://localhost:8080/healthz"]`,
	`      interval: 10s`,
	`const credentialsPath = process.env.CREDENTIALS_FILE;`,
	`export async function fetchToken(client, scope) {`,
	`  const res = await client.request({ method: "POST", path: "/oauth/token", scope });`,
	`  return res.json();`,
	`}`,
	`module.exports = { fetchToken, refreshAuth, clearSecretCache };`,
	`for _, rule := range rules { if rule.Enabled { active = append(active, rule) } }`,
	`	var wg sync.WaitGroup`,
	`	results := make(chan Result, len(plugins))`,
	`	for _, p := range plugins {`,
	`		wg.Add(1)`,
	`		go func() { defer wg.Done(); results <- p.Scan(ctx, target) }()`,
	`	}`,
	`	wg.Wait()`,
	`# TODO: rotate the signing material before the next release`,
	`SELECT id, name, created_at FROM users WHERE active = true ORDER BY id;`,
	`func TestHandlerRejectsEmptyAuthHeader(t *testing.T) {`,
	`	got := run(t, "push", "--dry-run")`,
	`	if got.ExitCode != 0 { t.Fatalf("exit = %d", got.ExitCode) }`,
	`.btn-primary { color: #fff; background: #0b5fff; padding: 4px 12px; }`,
	`<div class="card"><h2>Review queue</h2><ul id="findings"></ul></div>`,
	`    "scripts": { "build": "tsc -p .", "test": "jest --ci" },`,
	`The quick brown fox jumps over the lazy dog, twice, for good measure.`,
	`  // pwd is the working directory here, not a credential`,
	`  return nil`,
}

var benchNoMatchLines = []string{
	`func add(a, b int) int { return a + b }`,
	`for i := 0; i < n; i++ { sum += values[i] }`,
	`<li class="nav-item"><a href="/review">Review</a></li>`,
	`    - name: build image`,
	`      run: docker build -t example/gateway .`,
	`SELECT count(*) FROM pushes WHERE created_at > now() - interval '1 day';`,
	`let total = items.reduce((acc, it) => acc + it.price * it.qty, 0);`,
	`   margin: 0 auto; max-width: 960px; font-family: system-ui, sans-serif;`,
	`The quick brown fox jumps over the lazy dog.`,
	`}`,
	``,
	`var ErrNotFound = errors.New("not found")`,
}

var benchHitLines = []string{
	`// akia and asia and abia are the prefixes the aws rule looks for`,
	`notes: ghp_ ghs_ gho_ prefixes, sk_live_ and rk_test_ prefixes, xox too`,
	`aiza sqg_ eyj in prose; the word private key and passwd and pwd appear`,
	`password passwd pwd secret token auth credential apikey api_key api-key`,
	`See the aws docs: authentication token, secret rotation, credential store`,
	`xoxb xoxp placeholders for the slack rule; sk_test_ for stripe; acca`,
	`the eyj prefix starts a base64 JSON header; auth schemes use it with token`,
	`apiKey api.key api-key naming: pick one, then document the secret rotation`,
}

// benchLongLine is one 4 KB minified-style line with scattered identifiers.
func benchLongLine() string {
	var b strings.Builder
	for i := 0; b.Len() < 4096; i++ {
		switch i % 7 {
		case 0:
			fmt.Fprintf(&b, "function f%d(a,b){return a+b*%d}", i, i)
		case 3:
			fmt.Fprintf(&b, "var t%d=authToken%d;", i, i)
		default:
			fmt.Fprintf(&b, "var v%d=%d,w%d=[%d,%d];", i, i*3, i, i, i+1)
		}
	}
	return b.String()[:4096]
}

var benchNonASCIILines = []string{
	`// 日本語のコメント: トークンの検証を行う関数です`,
	`msg := "ユーザー認証に失敗しました。もう一度お試しください。"`,
	`<p>Привет, мир! Это тестовая строка без секретов.</p>`,
	`// Größe, Straße, Überprüfung der Eingabe — Kommentar auf Deutsch`,
	`名前: 山田太郎 / 部署: 開発部 / 備考: 週次レビューに参加`,
	`label = "café résumé naïve façade — prix: 12 €"`,
	`// 这是一个关于密钥轮换的说明，不包含任何凭据，auth 仅作标识符`,
	`emoji := "ok ✅ done 🎉 next 🚀 token 🔑 secret 🤫"`,
}

func BenchmarkPrefilter(b *testing.B) {
	sets := []struct {
		name  string
		lines []string
	}{
		{"source", benchSourceLines},
		{"nomatch", benchNoMatchLines},
		{"hits", benchHitLines},
		{"long", []string{benchLongLine()}},
		{"nonascii", benchNonASCIILines},
	}
	for _, set := range sets {
		// Lowercase outside the timed loop: both variants read the
		// same bytes, so only the prefilter itself is timed.
		lowered := make([][]byte, len(set.lines))
		total := 0
		for i, l := range set.lines {
			lowered[i] = appendLower(nil, l)
			total += len(l)
		}
		b.Run("set="+set.name+"/impl=naive", func(b *testing.B) {
			b.SetBytes(int64(total))
			b.ReportAllocs()
			n := 0
			for b.Loop() {
				for _, lower := range lowered {
					for i := range DefaultRules {
						if DefaultRules[i].mayMatch(lower) {
							n++
						}
					}
				}
			}
			_ = n
		})
		b.Run("set="+set.name+"/impl=automaton", func(b *testing.B) {
			cand := make([]bool, len(DefaultRules))
			var buf []int
			b.SetBytes(int64(total))
			b.ReportAllocs()
			n := 0
			for b.Loop() {
				for _, lower := range lowered {
					buf = defaultPrefilter.candidates(lower, cand, buf)
					for _, c := range cand {
						if c {
							n++
						}
					}
				}
			}
			_ = n
		})
	}
}
