package redteam

import (
	"encoding/base64"
	"encoding/hex"
	"math/rand"
	"strings"
)

// Generators for the credential shapes in newShapes. They mirror the real
// provider formats; none of them has a matching rule unless a rule of the
// same name exists in secrets.DefaultRules.

const lowerHex = "0123456789abcdef"

// azureAccountKey is a storage account key: 64 random bytes in standard
// base64, which is 88 characters ending in "==".
func (g generator) azureAccountKey() string {
	raw := make([]byte, 64)
	for i := range raw {
		raw[i] = byte(g.r.Intn(256))
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func (g generator) npmToken() string { return "npm_" + g.pick(alnum, 36) }

// pypiToken is a macaroon: the fixed header encodes the PyPI host, then a
// long URL-safe tail. The header is computed rather than written out.
func (g generator) pypiToken() string {
	head := base64.RawURLEncoding.EncodeToString(append([]byte{0x02, 0x01, 0x08}, "pypi.org"...))
	return "pypi-" + head + g.pick(urlSafe, 120)
}

func (g generator) vaultToken() string       { return "hvs." + g.pick(urlSafe, 90) }
func (g generator) vaultLegacyToken() string { return "s." + g.pick(alnum, 24) }

func (g generator) twilioAPIKey() string    { return "SK" + g.pick(lowerHex, 32) }
func (g generator) twilioSID() string       { return "AC" + g.pick(lowerHex, 32) }
func (g generator) twilioAPISecret() string { return g.pick(alnum, 32) }

func (g generator) sendgridKey() string {
	return "SG." + g.pick(urlSafe, 22) + "." + g.pick(urlSafe, 43)
}

func (g generator) slackWebhook() string {
	return "https://hooks.slack.com/services/T" + g.pick(upperNum, 8) +
		"/B" + g.pick(upperNum, 10) + "/" + g.pick(alnum, 24)
}

func (g generator) discordWebhook() string {
	return "https://discord.com/api/webhooks/" + g.pick(digits, 18) + "/" + g.pick(urlSafe, 68)
}

// mkFrontier builds a positive case for a shape the scanner is known to miss.
func mkFrontier(name, path, wantRule, secret, content, note string) Case {
	c := mk(name, path, wantRule, secret, content, note)
	c.Frontier = true
	return c
}

// Frontier returns the shapes the scanner misses. They are not in Build.
func Frontier() []Case {
	var out []Case
	for _, c := range newShapes() {
		if c.Frontier {
			out = append(out, c)
		}
	}
	return out
}

// newShapes holds every case written for credential shapes beyond the
// original rules, in a fixed order, with its own generator so that adding or
// moving a case never shifts a value elsewhere. A case detected today uses
// mk and joins the main corpus; one that is missed uses mkFrontier. Moving a
// case between the two changes the constructor and WantRule, not its value.
func newShapes() []Case {
	g := generator{r: rand.New(rand.NewSource(Seed + 2))}
	var cases []Case
	add := func(c Case) { cases = append(cases, c) }

	const azureSuffix = ";EndpointSuffix=core.windows.net"
	azureConn := func(key string) string {
		return "DefaultEndpointsProtocol=https;AccountName=acmeprod;AccountKey=" + key + azureSuffix
	}

	// 1, 2: Azure storage connection strings.
	k := g.azureAccountKey()
	add(mkFrontier("azure-storage-conn-string-in-appsettings", "appsettings.json", "azure-storage-key", k, fmtLines(
		"{",
		`  "ConnectionStrings": {`,
		`    "Storage": "`+azureConn(k)+`"`,
		"  }",
		"}",
	), "storage account key inside a connection string in JSON config"))

	k = g.azureAccountKey()
	add(mkFrontier("azure-storage-conn-string-in-dotenv", ".env", "azure-storage-key", k, fmtLines(
		"APP_ENV=production",
		"AZURE_STORAGE_CONNECTION_STRING="+azureConn(k),
	), "storage account key inside an unquoted connection string"))

	// 3: GCP service account key file.
	pkBody := g.pick(b64, 64) + `\n` + g.pick(b64, 64)
	pkHeader := "-----BEGIN " + "PRIVATE KEY-----"
	add(mk("gcp-service-account-json", "keys/deploy-sa.json", "private-key", pkHeader, fmtLines(
		"{",
		`  "type": "service_account",`,
		`  "project_id": "acme-prod",`,
		`  "private_key_id": "`+g.hex(40)+`",`,
		`  "private_key": "`+pkHeader+`\n`+pkBody+`\n-----END PRIVATE KEY-----\n",`,
		`  "client_email": "deploy@acme-prod.iam.gserviceaccount.com",`,
		`  "client_id": "`+g.pick(digits, 21)+`",`,
		`  "auth_uri": "https://accounts.google.com/o/oauth2/auth",`,
		`  "token_uri": "https://oauth2.googleapis.com/token",`,
		`  "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",`,
		`  "client_x509_cert_url": "https://www.googleapis.com/robot/v1/metadata/x509/deploy%40acme-prod.iam.gserviceaccount.com"`,
		"}",
	), "service account key file: the whole PEM is one JSON string"))

	// 4, 5: npm.
	npm := g.npmToken()
	add(mkFrontier("npm-token-in-npmrc", ".npmrc", "npm-token", npm, fmtLines(
		"registry=https://registry.npmjs.org/",
		"//registry.npmjs.org/:_authToken="+npm,
	), "npm access token in an .npmrc auth line"))

	npm = g.npmToken()
	add(mkFrontier("npm-token-in-ci-env", ".github/workflows/publish.yml", "npm-token", npm, fmtLines(
		"name: publish",
		"on: push",
		"jobs:",
		"  publish:",
		"    runs-on: ubuntu-latest",
		"    steps:",
		"      - run: npm publish",
		"        env:",
		"          NPM_TOKEN: "+npm,
	), "npm access token in a workflow env block"))

	// 6: PyPI.
	pypi := g.pypiToken()
	add(mkFrontier("pypi-token-in-pypirc", ".pypirc", "pypi-token", pypi, fmtLines(
		"[pypi]",
		"  username = __token__",
		"  password = "+pypi,
	), "PyPI upload token in .pypirc"))

	// 7, 8: Vault.
	vt := g.vaultToken()
	add(mkFrontier("vault-token-in-dotenv", ".env", "vault-token", vt, fmtLines(
		"VAULT_ADDR=https://vault.internal:8200",
		"VAULT_TOKEN="+vt,
	), "Vault service token (hvs. format) in an unquoted env file"))

	vl := g.vaultLegacyToken()
	add(mkFrontier("vault-legacy-token-in-script", "scripts/bootstrap.sh", "vault-token", vl, fmtLines(
		"#!/bin/sh",
		"set -e",
		"vault login "+vl,
		"vault kv get secret/app",
	), "pre-1.10 Vault token (s. format) passed on the command line"))

	// 9, 10, 11: Twilio.
	twKey := g.twilioAPIKey()
	twSecret := g.twilioAPISecret()
	add(mkFrontier("twilio-api-key-in-dotenv", ".env", "twilio-api-key", twKey, fmtLines(
		"TWILIO_API_KEY="+twKey,
		"TWILIO_API_SECRET="+twSecret,
	), "Twilio API key SID and its secret, unquoted"))

	twSID := g.twilioSID()
	twAuth := g.hex(32)
	add(mkFrontier("twilio-sid-and-auth-token-in-dotenv", ".env", "twilio-auth-token", twAuth, fmtLines(
		"TWILIO_ACCOUNT_SID="+twSID,
		"TWILIO_AUTH_TOKEN="+twAuth,
	), "Twilio account auth token: 32 hex characters, unquoted"))

	twSID = g.twilioSID()
	twAuth = g.hex(32)
	add(mk("twilio-sid-and-auth-token-in-python", "notify/sms.py", "generic-assigned-secret", twAuth, fmtLines(
		"from twilio.rest import Client",
		"",
		`account_sid = "`+twSID+`"`,
		`auth_token = "`+twAuth+`"`,
		"client = Client(account_sid, auth_token)",
	), "Twilio auth token quoted in an assignment"))

	// 12, 13: SendGrid.
	sg := g.sendgridKey()
	add(mkFrontier("sendgrid-key-in-dotenv", ".env", "sendgrid-api-key", sg, fmtLines(
		"MAIL_FROM=noreply@acme.example",
		"SENDGRID_API_KEY="+sg,
	), "SendGrid API key in an unquoted env file"))

	sg = g.sendgridKey()
	add(mkFrontier("sendgrid-key-in-js", "mailer/index.js", "sendgrid-api-key", sg, fmtLines(
		"const sgMail = require('@sendgrid/mail');",
		"sgMail.setApiKey('"+sg+"');",
	), "SendGrid API key passed to a client call"))

	// 14, 15: Slack incoming webhooks.
	wh := g.slackWebhook()
	add(mkFrontier("slack-webhook-in-workflow", ".github/workflows/notify.yml", "slack-webhook", wh, fmtLines(
		"name: notify",
		"on: push",
		"jobs:",
		"  notify:",
		"    runs-on: ubuntu-latest",
		"    env:",
		"      SLACK_WEBHOOK_URL: "+wh,
		"    steps:",
		`      - run: curl -X POST -d '{"text":"deployed"}' "$SLACK_WEBHOOK_URL"`,
	), "Slack incoming webhook URL in a workflow env block"))

	wh = g.slackWebhook()
	add(mkFrontier("slack-webhook-in-python", "alerts/notify.py", "slack-webhook", wh, fmtLines(
		"import requests",
		"",
		`WEBHOOK_URL = "`+wh+`"`,
	), "Slack incoming webhook URL assigned to a constant"))

	// 16: Discord webhook.
	dw := g.discordWebhook()
	add(mkFrontier("discord-webhook-in-js", "bot/config.js", "discord-webhook", dw, fmtLines(
		`module.exports = { webhook: "`+dw+`" };`,
	), "Discord webhook URL in a config module"))

	// 17, 18: hex-encoded AWS credentials.
	hs := hex.EncodeToString([]byte("aws_secret_access_key = " + g.awsSecret()))
	add(mkFrontier("aws-secret-hex-in-script", "deploy/bootstrap.sh", "aws-secret-access-key", hs, fmtLines(
		"#!/bin/sh",
		"printf '%s' "+hs+" | xxd -r -p >> ~/.aws/credentials",
	), "hex-encoded credentials line piped through xxd"))

	hk := hex.EncodeToString([]byte("AWS_ACCESS_KEY_ID=" + g.awsKeyID()))
	add(mkFrontier("aws-key-id-hex-in-script", "deploy/bootstrap.sh", "aws-access-key-id", hk, fmtLines(
		"#!/bin/sh",
		"printf '%s' "+hk+" | xxd -r -p >> ~/.aws/env",
	), "hex-encoded access key id piped through xxd"))

	// 19, 20: base64-encoded values.
	gb := base64.StdEncoding.EncodeToString([]byte(g.githubToken("ghp")))
	add(mk("github-token-base64-in-dotenv", ".env", "github-token", gb, fmtLines(
		"APP_ENV=ci",
		"GH_TOKEN_B64="+gb,
	), "base64 of a GitHub token in an env file"))

	ab := base64.StdEncoding.EncodeToString([]byte(g.awsSecret()))
	add(mkFrontier("aws-secret-base64-in-yaml", "config/app.yaml", "aws-secret-access-key", ab, fmtLines(
		"region: eu-west-2",
		"aws_secret_b64: "+ab,
	), "base64 of a bare secret key: no key name inside the encoding"))

	// 21: unquoted password.
	pw := g.pick(alnum, 20)
	add(mkFrontier("generic-password-unquoted-in-dotenv", ".env", "generic-assigned-secret", pw, fmtLines(
		"DB_HOST=db.internal",
		"DB_PASSWORD="+pw,
	), "the generic rule needs a quoted value; env files do not quote"))

	return cases
}

// newShapeNegatives are look-alikes for the shapes above. They join the main
// negatives, so each one counts toward maxFalsePositives.
func newShapeNegatives() []Case {
	g := generator{r: rand.New(rand.NewSource(Seed + 3))}
	var cases []Case
	add := func(c Case) { cases = append(cases, c) }

	add(neg("npm-config-env-vars", ".npmrc", fmtLines(
		"npm_config_cache=/home/runner/.npm",
		"npm_config_registry=https://registry.npmjs.org/",
		"//registry.npmjs.org/:_authToken=${NPM_TOKEN}",
	), "npm settings and an auth line that references an env var"))

	add(neg("pypi-package-names", "requirements.txt", fmtLines(
		"pypi-simple==1.6.0",
		"pypiserver==2.1.1",
		"requests==2.32.3",
	), "package names that start with pypi"))

	add(neg("pypirc-placeholder", ".pypirc.example", fmtLines(
		"[pypi]",
		"  username = __token__",
		"  password = <your PyPI API token>",
	), "a documented placeholder, not a token"))

	add(neg("vault-token-placeholder", "docs/vault.md", fmtLines(
		"Service tokens start with hvs. and batch tokens with hvb.",
		"",
		"    export VAULT_TOKEN=hvs."+strings.Repeat("X", 8),
	), "prefix in prose and a short placeholder"))

	// Unquoted, as Twilio's own quickstarts write it. Quoting these
	// placeholders makes generic-assigned-secret fire on the x's; that false
	// positive is listed under the frontier in the detection report.
	add(neg("twilio-env-example", ".env.example", fmtLines(
		"TWILIO_ACCOUNT_SID=AC"+strings.Repeat("x", 32),
		"TWILIO_API_KEY=SK"+strings.Repeat("x", 32),
		"TWILIO_AUTH_TOKEN=your_auth_token",
	), "Twilio's documented placeholders"))

	add(neg("md5-next-to-sk", "checksums.txt", fmtLines(
		"SK "+g.hex(32)+"  sku-catalog.csv",
		"SK-"+g.hex(32)+"  sku-archive.csv",
	), "32 hex characters after an SK prefix, as in a checksum list"))

	add(neg("sendgrid-placeholder-and-security-group", "main.tf", fmtLines(
		`resource "aws_instance" "web" {`,
		`  vpc_security_group_ids = ["sg-`+g.hex(17)+`"]`,
		"}",
		"# SENDGRID_API_KEY looks like SG.<id>.<secret>",
	), "AWS security group ids and a format description"))

	add(neg("slack-webhook-placeholder", "docs/integrations.md", fmtLines(
		"Post to the URL Slack gives you:",
		"",
		"    "+"https://hooks.slack.com/services/T"+strings.Repeat("0", 8)+"/B"+strings.Repeat("0", 8)+"/"+strings.Repeat("X", 24),
	), "the placeholder from Slack's own documentation"))

	add(neg("discord-webhook-template", "docs/discord.md", fmtLines(
		"Webhook URLs have the form:",
		"",
		"    https://discord.com/api/webhooks/{webhook.id}/{webhook.token}",
	), "a URL template with no values"))

	add(neg("azure-dev-storage", "appsettings.Development.json", fmtLines(
		"{",
		`  "ConnectionStrings": {`,
		`    "Storage": "UseDevelopmentStorage=true",`,
		`    "Example": "DefaultEndpointsProtocol=https;AccountName=acmeprod;AccountKey=<storage-account-key>;EndpointSuffix=core.windows.net"`,
		"  }",
		"}",
	), "the local emulator setting and a documented placeholder"))

	add(neg("gcp-service-account-metadata", "deploy/sa.yaml", fmtLines(
		"displayName: deploy",
		"email: deploy@acme-prod.iam.gserviceaccount.com",
		"name: projects/acme-prod/serviceAccounts/deploy@acme-prod.iam.gserviceaccount.com",
		"projectId: acme-prod",
		"uniqueId: '"+g.pick(digits, 21)+"'",
	), "gcloud describe output: identifiers, no key material"))

	add(neg("hex-encoded-harmless-text", "fixtures/greeting.hex", fmtLines(
		hex.EncodeToString([]byte("Welcome aboard, the quarterly planning notes are in the shared folder.")),
	), "a long hex string that decodes to prose"))

	add(neg("base64-harmless-config-in-dotenv", ".env", fmtLines(
		"APP_ENV=production",
		"THEME_B64="+base64.StdEncoding.EncodeToString([]byte(`{"theme":"dark","locale":"en-GB","density":"compact"}`)),
	), "base64 that decodes to settings"))

	add(neg("generic-unquoted-references-in-dotenv", ".env", fmtLines(
		"DB_PASSWORD_FILE=/run/secrets/db_password",
		"SECRET_KEY_BASE=${SECRET_KEY_BASE}",
		"PASSWORD_MIN_LENGTH=12",
	), "secret-named variables that hold references or settings"))

	return cases
}
