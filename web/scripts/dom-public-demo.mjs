// Browser DOM test for the PUBLIC demo pages (server-rendered, no JavaScript).
//
// Drives the real pages in headless Chromium, behind the TLS proxy the Go test
// puts in front of `gateway serve` in demo mode, and proves, on every page:
//
//   - no forbidden string (a raw secret, or a window of its hidden part) is in
//     the full HTML, in document.body.innerText, in form control values, in any
//     network response (URL, headers, body) or in any console message;
//   - the Content Security Policy is sent with EVERY document response (errors
//     and redirects too) and nothing violates it;
//   - there is no script at all: no <script> element in the DOM or in any
//     document body, no inline event handler attribute, no javascript: URL;
//   - the landing page DOES show AWS's two documented example values (they are
//     meant to be there, so they are not forbidden strings), and nothing that
//     was blocked is shown anywhere.
//
// It visits /, /demo/holds, every /demo/holds/{id} and /demo/upstream; types a
// note holding a secret into the approve form (refused, masked excerpt shown,
// raw note nowhere, not even in the textarea); approves one hold with a clean
// note and rejects another; and reloads /demo/upstream until the approved
// branch is listed with a masked subject.
//
// Run by test/e2e/dashboard_dom_test.go (TestDashboardDOMRedactionPublicDemo),
// which prepares the fixture and the forbidden strings. The checking code is
// shared with dom-redaction.mjs and lives in dom-lib.mjs. Not part of the
// build: playwright is a devDependency only.
//
// Inputs (environment):
//   PUBLIC_URL        origin of the TLS proxy, e.g. https://127.0.0.1:41233
//   SECRETS_FILE      JSON array of forbidden strings (full secrets and windows)
//   EXPECT_FILE       JSON:
//     landing         strings the landing page must show (the AWS examples)
//     holds           [{id, ref}] every held push, all pending at the start
//     visible         masked excerpts that must appear on the hold pages
//     absent          strings that must appear on no page (a blocked branch)
//     note            {secret, masked, rule}: typed into the approve form of
//                     noteHold; must be refused with masked and rule shown
//     noteHold        id of the hold the refused note is typed into
//     approve         {id, ref, subjectMasked}: approved with a clean note;
//                     ref must then be on /demo/upstream with subjectMasked
//     reject          {id, ref}: rejected; ref must never be on /demo/upstream
//   PW_CHROMIUM_PATH  optional: a Chromium binary to launch
//
// Output: a JSON summary on stdout. Exit 0 on success. On any failure exit 1
// with lines on stderr naming the page and the forbidden string's INDEX in
// SECRETS_FILE; the secret itself is never printed.

import { readFileSync } from 'node:fs'
import { createChecker, need as needVar } from './dom-lib.mjs'

const need = (name) => needVar('dom-public-demo', name)
const die = (msg) => {
  console.error(`dom-public-demo: ${msg}`)
  process.exit(2)
}

const BASE = need('PUBLIC_URL').replace(/\/+$/, '')
const FORBIDDEN = JSON.parse(readFileSync(need('SECRETS_FILE'), 'utf8'))
const EXPECT = JSON.parse(readFileSync(need('EXPECT_FILE'), 'utf8'))
const CHROMIUM = process.env.PW_CHROMIUM_PATH || ''

if (!Array.isArray(FORBIDDEN) || FORBIDDEN.length === 0 || FORBIDDEN.some((s) => typeof s !== 'string' || s === '')) {
  die('SECRETS_FILE must be a non-empty JSON array of non-empty strings')
}
if (!Array.isArray(EXPECT.holds) || EXPECT.holds.length < 3) die('EXPECT_FILE.holds needs at least three holds')
for (const k of ['secret', 'masked', 'rule']) if (!EXPECT.note || !EXPECT.note[k]) die(`EXPECT_FILE.note.${k} is required`)
if (!FORBIDDEN.includes(EXPECT.note.secret)) die('EXPECT_FILE.note.secret must be one of the SECRETS_FILE strings')
for (const k of ['approve', 'reject']) if (!EXPECT[k] || !EXPECT[k].id || !EXPECT[k].ref) die(`EXPECT_FILE.${k} needs id and ref`)
if (!EXPECT.approve.subjectMasked) die('EXPECT_FILE.approve.subjectMasked is required')
if (!EXPECT.noteHold) die('EXPECT_FILE.noteHold is required')
if (!Array.isArray(EXPECT.landing) || EXPECT.landing.length === 0) die('EXPECT_FILE.landing is required')
const ABSENT = Array.isArray(EXPECT.absent) ? EXPECT.absent : []
const VISIBLE = Array.isArray(EXPECT.visible) ? EXPECT.visible : []
for (const s of EXPECT.landing) if (FORBIDDEN.some((f) => s.includes(f) || f.includes(s))) die('a landing string overlaps a forbidden string')

const h = await createChecker({
  tag: 'dom-public-demo',
  forbidden: FORBIDDEN,
  chromiumPath: CHROMIUM,
  cspNeedles: ["default-src 'none'", "style-src 'self'", "form-action 'self'"],
  cspEveryDocument: true,
  noScripts: true,
})
const { page, context, browser, failures, stats, fail, checkText, checkPage } = h

const texts = {} // page name -> innerText, for the end-of-run assertions
let selfTestResult = null
let cookies = []

/** Loads path, runs every check on it and returns the page's innerText. */
async function visit(name, path) {
  h.cur = name
  await page.goto(BASE + path, { waitUntil: 'load' })
  return look(name)
}

async function look(name) {
  const text = await checkPage(name)
  texts[name] = text
  const html = await page.content()
  for (const a of ABSENT) {
    if (text.includes(a) || html.includes(a)) fail(name, `"${a}" is on the page, but it must be shown nowhere`)
  }
  return text
}

const holdPath = (id) => `/demo/holds/${encodeURIComponent(id)}`
const IDS = EXPECT.holds.map((x) => x.id)

/** Lands on a hold page, fills a form's note and presses its button. */
async function decide(name, id, which, note) {
  await visit(`${name} (load)`, holdPath(id))
  const area = page.locator(`#note-${which}`)
  await area.fill(note)
  h.cur = name
  await page.locator(`button.${which}`).click()
  await page.waitForLoadState('load')
}

try {
  // 1. The landing page: shows the AWS examples on purpose.
  const landing = await visit('landing', '/')
  for (const s of EXPECT.landing) if (!landing.includes(s)) fail('landing', 'the landing page does not show an expected example value')
  await page.getByRole('heading', { name: 'Try to leak a secret' }).waitFor()

  // 2. The list, every hold's page, and the upstream, before any decision.
  const list = await visit('holds list', '/demo/holds')
  for (const id of IDS) if (!(await page.locator(`a[href="${holdPath(id)}"]`).count())) fail('holds list', `hold #${IDS.indexOf(id)} is not linked`)
  for (const [i, x] of EXPECT.holds.entries()) if (!list.includes(x.ref)) fail('holds list', `hold #${i}'s branch is not listed`)
  for (const [i, id] of IDS.entries()) {
    await visit(`hold ${i + 1} detail`, holdPath(id))
    await page.getByRole('heading', { name: /^Findings \(\d+\)/ }).waitFor()
    await page.getByRole('heading', { name: 'Decide' }).waitFor()
  }
  const emptyUp = await visit('upstream (before)', '/demo/upstream')
  if (!emptyUp.includes('nothing has reached the upstream yet')) fail('upstream (before)', 'the empty upstream message is missing')

  // 3. A note with a secret in it is refused; nothing raw comes back.
  await decide('approve with secret note', EXPECT.noteHold, 'approve', `looks fine, the key is ${EXPECT.note.secret}`)
  const alert = page.getByRole('alert')
  await alert.waitFor()
  const msg = await alert.innerText()
  if (!msg.includes(EXPECT.note.masked)) fail('approve with secret note', 'the refusal does not show the masked excerpt of the secret')
  if (!msg.includes(EXPECT.note.rule)) fail('approve with secret note', `the refusal does not name rule ${EXPECT.note.rule}`)
  checkText('approve with secret note', 'refusal message', msg)
  // The page is a fresh render: the textarea must be empty, so the raw note is
  // not echoed back even into a form control.
  if ((await page.locator('#note-approve').inputValue()) !== '') fail('approve with secret note', 'the refused note was put back into the textarea')
  await look('approve with secret note (refused)')
  if (await page.locator('.state-approved, .state-rejected').count()) fail('approve with secret note', 'the hold was resolved by a refused note')

  // 4. Approve one hold, reject another, with ordinary notes.
  await decide('approve', EXPECT.approve.id, 'approve', 'reviewed: this is a documented example value, safe to release')
  await page.locator('.state-approved').waitFor()
  await look('hold approved')
  await decide('reject', EXPECT.reject.id, 'reject', 'real-looking credential in a commit, rejected')
  await page.locator('.state-rejected').waitFor()
  await look('hold rejected')

  // 5. The approved branch reaches the upstream (forwarding is asynchronous).
  h.cur = 'upstream (after approve)'
  await page.goto(BASE + '/demo/upstream', { waitUntil: 'load' })
  const until = Date.now() + 30000
  while (!(await page.getByText(EXPECT.approve.ref, { exact: true }).count())) {
    if (Date.now() > until) {
      fail('upstream (after approve)', 'the approved branch never appeared on /demo/upstream')
      break
    }
    await new Promise((r) => setTimeout(r, 300))
    await page.reload({ waitUntil: 'load' })
  }
  const up = await look('upstream (after approve)')
  if (!up.includes(EXPECT.approve.subjectMasked)) fail('upstream (after approve)', 'the approved branch is not shown with its masked subject')
  if (up.includes(EXPECT.reject.ref)) fail('upstream (after approve)', 'the rejected branch is on the upstream page')

  // 6. Everything again after the decisions.
  await visit('landing (after decisions)', '/')
  await visit('holds list (after decisions)', '/demo/holds')
  for (const [i, id] of IDS.entries()) await visit(`hold ${i + 1} detail (after decisions)`, holdPath(id))

  // 7. The visible excerpts really are on screen: not passing by showing nothing.
  const shown = Object.entries(texts).filter(([n]) => n.startsWith('hold ')).map(([, t]) => t).join('\n')
  for (const [i, v] of VISIBLE.entries()) if (!shown.includes(v)) fail('hold pages', `expected masked excerpt #${i} is not shown on any hold page`)

  // 8. The CSRF cookie: HttpOnly, Secure, SameSite=Strict, never visible to script.
  cookies = await context.cookies()
  const csrf = cookies.find((c) => c.name === 'demo_csrf')
  if (!csrf) fail('cookies', 'no demo_csrf cookie was set')
  else {
    if (!csrf.httpOnly) fail('cookies', 'demo_csrf is not HttpOnly')
    if (!csrf.secure) fail('cookies', 'demo_csrf is not Secure')
    if (csrf.sameSite !== 'Strict') fail('cookies', `demo_csrf SameSite is ${csrf.sameSite}, want Strict`)
  }

  // 9. Positive control: the CSP really blocks inline code here, and the
  // violation listener really sees it (see dom-lib.mjs).
  selfTestResult = await h.cspSelfTest()
} catch (e) {
  fail(h.cur, `script error: ${String(e && e.message ? e.message : e).split('\n')[0]}`)
} finally {
  await Promise.allSettled(h.pending.splice(0))
  await browser.close()
}

if (stats.pages.length > 0) {
  if (stats.bodiesChecked < 20) fail('network', `only ${stats.bodiesChecked} response bodies were checked`)
  if (stats.documents < 10) fail('network', `only ${stats.documents} HTML documents were seen`)
}

const summary = {
  ok: failures.length === 0,
  forbiddenStrings: FORBIDDEN.length,
  pagesChecked: stats.pages.length,
  pages: stats.pages,
  responses: stats.responses,
  responseBodiesChecked: stats.bodiesChecked,
  responseBodiesUnreadable: stats.bodiesUnreadable,
  htmlDocuments: stats.documents,
  consoleMessages: stats.consoleMessages,
  cspViolations: stats.cspViolations,
  cspSelfTest: selfTestResult,
  textChecks: stats.checks,
  cookies: cookies.map((c) => ({ name: c.name, httpOnly: c.httpOnly, sameSite: c.sameSite, secure: c.secure })),
  failures,
}
console.log(JSON.stringify(summary, null, 2))
if (failures.length) {
  console.error(`dom-public-demo: ${failures.length} failure(s)`)
  process.exit(1)
}
