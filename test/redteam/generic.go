package redteam

import (
	"encoding/base64"
	"math/rand"
	"net/url"
	"strings"
)

// genericGenerator has its own seed, so adding these cases leaves every value
// generated for the other cases unchanged.
func genericGenerator() generator {
	return generator{r: rand.New(rand.NewSource(Seed + 4))}
}

// genericPositives are credentials only generic-assigned-secret can catch:
// a URL that carries one. They guard the narrow Ignore on that rule, which
// skips URLs without userinfo, query string or fragment.
func genericPositives(g generator) []Case {
	var cases []Case
	add := func(c Case) { cases = append(cases, c) }

	pw := g.pick(alnum, 20)
	add(mk("generic-db-url-with-password", "config/app.yaml", "generic-assigned-secret", pw, fmtLines(
		"database:",
		`  credentials: "postgres://orders:`+pw+`@db.internal:5432/orders"`,
	), "a password in a connection URL's userinfo is not skipped as a plain URL"))

	tok := g.pick(alnum, 40)
	add(mk("generic-git-remote-with-token", "scripts/mirror.sh", "generic-assigned-secret", tok, fmtLines(
		`MIRROR_AUTH_URL="https://deploy:`+tok+`@git.example.com/acme/api.git"`,
		`git push --mirror "$MIRROR_AUTH_URL"`,
	), "a token in an https URL's userinfo"))

	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(g.r.Intn(256))
	}
	sig := url.QueryEscape(base64.StdEncoding.EncodeToString(raw))
	add(mk("generic-azure-sas-url", "deploy/backup.env", "generic-assigned-secret", sig, fmtLines(
		`BACKUP_SAS_TOKEN_URL="https://acmebackups.blob.core.windows.net/nightly?sv=2022-11-02&ss=b&srt=co&sp=rwl&se=2027-01-01T00:00:00Z&spr=https&sig=`+sig+`"`,
	), "a signed query string makes the URL a credential"))

	return cases
}

// genericNegatives are look-alikes that generic-assigned-secret used to flag
// and must now leave alone. They join the main negatives.
func genericNegatives() []Case {
	var cases []Case
	add := func(c Case) { cases = append(cases, c) }

	add(neg("twilio-env-example-quoted", ".env.example", fmtLines(
		`TWILIO_ACCOUNT_SID="AC`+strings.Repeat("x", 32)+`"`,
		`TWILIO_API_KEY="SK`+strings.Repeat("x", 32)+`"`,
		"TWILIO_AUTH_TOKEN=your_auth_token",
	), "the quoted form of Twilio's documented placeholders"))

	add(neg("gcp-external-account-config", "keys/wif.json", fmtLines(
		`{`,
		`  "type": "external_account",`,
		`  "audience": "//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/providers/github",`,
		`  "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",`,
		`  "token_url": "https://sts.googleapis.com/v1/token",`,
		`  "credential_source": {`,
		`    "file": "/var/run/secrets/token"`,
		`  }`,
		`}`,
	), "workload identity federation config: no secret in it"))

	return cases
}
