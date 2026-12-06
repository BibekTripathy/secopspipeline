// Browser DOM redaction test for the reviewer dashboard.
//
// Drives the real dashboard in headless Chromium (playwright, the library) and
// proves, on every page, that
//
//   - no forbidden string (a raw secret, or a window of its hidden part) is in
//     the full HTML, in document.body.innerText, in form control values, in any
//     network response (URL, headers, body) or in any console message;
//   - the Content Security Policy is sent with every HTML document and nothing
//     violates it (no securitypolicyviolation event, no CSP console error, no
//     inline script/style/handler in the rendered DOM);
//   - the review token is never in localStorage, sessionStorage, IndexedDB,
//     document.cookie, the URL or the DOM, and the session cookie is HttpOnly.
//
// It is run by test/e2e/dashboard_dom_test.go (TestDashboardDOMRedaction),
// which prepares the fixture and the forbidden strings. The checking code
// itself is shared with the public-demo script and lives in dom-lib.mjs. Not
// part of the build: playwright is a devDependency only and nothing here is
// bundled into dist/.
//
// Inputs (environment):
//   DASHBOARD_URL     admin listener base, e.g. http://127.0.0.1:41233
//   DASHBOARD_TOKEN   review personal access token
//   SECRETS_FILE      JSON array of forbidden strings (full secrets and windows)
//   HOLD_IDS          comma-separated hold ids; the FIRST is approved, the LAST
//                     rejected (at least two)
//   EXPECT_FILE       JSON {"noteSecret","noteMasked","noteRule","visible":[...]}:
//                     noteSecret is typed into an approve note (must be refused
//                     with the masked excerpt noteMasked and rule noteRule);
//                     visible are masked excerpts that must appear on the hold
//                     detail pages (so the test cannot pass by showing nothing)
//   PW_CHROMIUM_PATH  optional: a Chromium binary to launch instead of the one
//                     playwright resolves itself
//
// Output: a JSON summary on stdout. Exit 0 on success. On any failure exit 1
// with lines on stderr naming the page and the forbidden string's INDEX in
// SECRETS_FILE; the secret itself is never printed (all output is scrubbed).

import { readFileSync } from 'node:fs'
import { createChecker, need as needVar } from './dom-lib.mjs'

// ---- inputs ---------------------------------------------------------------

const need = (name) => needVar('dom-redaction', name)

const BASE = need('DASHBOARD_URL').replace(/\/+$/, '')
const TOKEN = need('DASHBOARD_TOKEN')
const FORBIDDEN = JSON.parse(readFileSync(need('SECRETS_FILE'), 'utf8'))
const HOLDS = need('HOLD_IDS').split(',').map((s) => s.trim()).filter(Boolean)
const EXPECT = JSON.parse(readFileSync(need('EXPECT_FILE'), 'utf8'))
const CHROMIUM = process.env.PW_CHROMIUM_PATH || ''

if (!Array.isArray(FORBIDDEN) || FORBIDDEN.length === 0 || FORBIDDEN.some((s) => typeof s !== 'string' || s === '')) {
  console.error('dom-redaction: SECRETS_FILE must be a non-empty JSON array of non-empty strings')
  process.exit(2)
}
if (HOLDS.length < 2) {
  console.error('dom-redaction: HOLD_IDS needs at least two holds (first is approved, last rejected)')
  process.exit(2)
}
for (const k of ['noteSecret', 'noteMasked', 'noteRule']) {
  if (typeof EXPECT[k] !== 'string' || !EXPECT[k]) {
    console.error(`dom-redaction: EXPECT_FILE.${k} is required`)
    process.exit(2)
  }
}
const VISIBLE = Array.isArray(EXPECT.visible) ? EXPECT.visible : []
if (!FORBIDDEN.includes(EXPECT.noteSecret)) {
  console.error('dom-redaction: EXPECT_FILE.noteSecret must be one of the SECRETS_FILE strings')
  process.exit(2)
}

const TOKEN_LABEL = 'review token'

const h = await createChecker({
  tag: 'dom-redaction',
  forbidden: FORBIDDEN,
  secretToken: TOKEN,
  tokenLabel: TOKEN_LABEL,
  chromiumPath: CHROMIUM,
  cspNeedles: ["default-src 'none'", "script-src 'self'", "style-src 'self'"],
})
const { page, context, browser, failures, stats, fail, checkText, checkPage } = h
const detailTexts = []

// ---- navigation helpers ---------------------------------------------------------

const dash = (p = '') => `${BASE}/dashboard/${p}`
const nav = () => page.getByRole('navigation', { name: 'Main' })
const holdHref = (id) => `a[href$="/holds/${encodeURIComponent(id)}"]`

async function goto(name, url) {
  h.cur = name
  await page.goto(url, { waitUntil: 'load' })
}

async function waitOverview() {
  await page.getByRole('heading', { name: 'Overview', level: 1 }).waitFor()
  await page.getByText('Held, awaiting review').waitFor()
}
async function waitHolds(expectIds) {
  await page.getByRole('heading', { name: 'Held pushes', level: 1 }).waitFor()
  if (expectIds) for (const id of expectIds) await page.locator(holdHref(id)).first().waitFor()
  else await page.locator('table, :text("No pushes are waiting for review.")').first().waitFor()
}
async function waitDetail() {
  await page.getByRole('heading', { name: /^Findings \(\d+\)/ }).waitFor()
  await page.getByRole('heading', { name: /^Commits \(\d+\)/ }).waitFor()
  await page.getByRole('heading', { name: 'Decision' }).waitFor()
}
async function waitAudit(n) {
  await page.locator('nav[aria-label="Pagination"], [role="alert"]').first().waitFor()
  if (n) await page.getByText(new RegExp(`Page ${n} of \\d+ \\(\\d+ entries\\)`)).waitFor()
}

/** Visits every audit page through the pager (Next links); returns page count. */
async function auditViaPager(prefix) {
  let n = 1
  await waitAudit(1)
  await checkPage(`${prefix} page 1`)
  for (;;) {
    const next = page.locator('nav[aria-label="Pagination"] a[rel="next"]')
    if ((await next.count()) === 0) break
    n++
    h.cur = `${prefix} page ${n}`
    await next.click()
    await waitAudit(n)
    await checkPage(`${prefix} page ${n}`)
    if (n > 200) throw new Error('audit pager did not end')
  }
  return n
}

// ---- the run ----------------------------------------------------------------------

let auditPages = 0
let cookies = []
let selfTestResult = null
try {
  // 1. Login page, through the real form.
  await goto('login', dash())
  await page.locator('#pat').waitFor()
  await page.waitForURL(/\/dashboard\/login$/)
  await checkPage('login')

  await page.locator('#pat').pressSequentially(TOKEN)
  const typedHtml = await page.content()
  if (typedHtml.includes(TOKEN)) fail('login (token typed)', `${TOKEN_LABEL} is in the page HTML while typed`)
  h.cur = 'login (submit)'
  await page.getByRole('button', { name: 'Sign in' }).click()
  await waitOverview()
  await checkPage('overview (after login)')

  cookies = await context.cookies()
  if (cookies.length === 0) fail('overview (after login)', 'no session cookie was set')
  for (const c of cookies) {
    if (!c.httpOnly) fail('overview (after login)', `cookie ${c.name} is not HttpOnly`)
    if (c.sameSite === 'None') fail('overview (after login)', `cookie ${c.name} has SameSite=None`)
    checkText('overview (after login)', `cookie ${c.name} is exposed to script`, await page.evaluate(() => document.cookie))
  }

  // 2. Through the UI: nav links and list links.
  h.cur = 'holds (nav)'
  await nav().getByRole('link', { name: 'Held pushes', exact: true }).click()
  await waitHolds(HOLDS)
  await checkPage('holds list')
  for (const id of HOLDS) {
    h.cur = `hold ${HOLDS.indexOf(id) + 1} (click)`
    await page.locator(holdHref(id)).first().click()
    await waitDetail()
    detailTexts.push(await checkPage(`hold ${HOLDS.indexOf(id) + 1} detail (ui)`))
    await page.getByRole('link', { name: '← Held pushes' }).click()
    await waitHolds(HOLDS)
  }
  h.cur = 'audit (nav)'
  await nav().getByRole('link', { name: 'Audit log', exact: true }).click()
  auditPages = await auditViaPager('audit (ui)')
  h.cur = 'overview (nav)'
  await nav().getByRole('link', { name: 'Overview', exact: true }).click()
  await waitOverview()
  await checkPage('overview (ui)')

  // 3. Direct URLs, a SPA deep link and not-found routes.
  await goto('overview (direct)', dash())
  await waitOverview()
  await checkPage('overview (direct)')
  await goto('holds (direct)', dash('holds'))
  await waitHolds(HOLDS)
  await checkPage('holds (direct)')
  for (const [i, id] of HOLDS.entries()) {
    await goto(`hold ${i + 1} (deep link)`, dash(`holds/${encodeURIComponent(id)}`))
    await waitDetail()
    detailTexts.push(await checkPage(`hold ${i + 1} detail (deep link)`))
  }
  await goto('audit (direct)', dash('audit?page=1'))
  await waitAudit(1)
  await checkPage('audit page 1 (direct)')
  await goto('audit (past the end)', dash(`audit?page=${auditPages + 1}`))
  await waitAudit()
  await checkPage(`audit page ${auditPages + 1} (direct, past the end)`)
  await goto('audit (bad page)', dash('audit?page=-3'))
  await waitAudit(1)
  await checkPage('audit page -3 (direct, clamped)')

  await goto('not found (unknown route)', dash('does/not/exist'))
  await waitOverview() // the router sends unknown routes to the overview
  await checkPage('not-found route (redirects to overview)')
  await goto('not found (unknown hold)', dash('holds/does-not-exist'))
  await page.getByRole('alert').filter({ hasText: 'not found' }).waitFor()
  await checkPage('unknown hold id')
  await goto('not found (asset)', dash('assets/missing-0000.js'))
  // Chromium wraps a non-HTML 404 body in its own viewer (with a style
  // attribute), so only the redaction checks apply to this page.
  await checkPage('missing asset (404)', { structure: false })

  // 4. Decisions through the UI buttons.
  const firstId = HOLDS[0]
  const lastId = HOLDS[HOLDS.length - 1]

  // 4a. An approve note holding a secret is refused; nothing raw comes back.
  {
    await goto('approve with secret note (load)', dash(`holds/${encodeURIComponent(firstId)}`))
    await waitDetail()
    const note = page.getByLabel(/^Comment/)
    await note.fill(`looks fine, the key is ${EXPECT.noteSecret}`)
    h.cur = 'approve with secret note'
    await page.getByRole('button', { name: 'Approve', exact: true }).click()
    // The confirm step echoes what the reviewer typed. That is their own
    // input, so this one dialog is not scanned; every page after it is.
    await page.getByRole('alertdialog').waitFor()
    await page.getByRole('button', { name: 'Confirm approve' }).click()
    const alert = page.getByRole('alert')
    await alert.waitFor()
    await page.getByRole('alertdialog').waitFor({ state: 'detached' })
    const msg = await alert.innerText()
    if (!msg.includes(EXPECT.noteMasked)) fail('approve with secret note', 'the refusal does not show the masked excerpt of the secret')
    if (!msg.includes(EXPECT.noteRule)) fail('approve with secret note', `the refusal does not name rule ${EXPECT.noteRule}`)
    checkText('approve with secret note', 'refusal message', msg)
    // The textarea still holds what the reviewer typed (form value, not HTML).
    await checkPage('approve with secret note (refused)', { ignoreFormValues: true })
    await note.fill('')
    await checkPage('approve with secret note (textarea cleared)')
    if (await page.getByText(/^This hold is /).count()) fail('approve with secret note', 'the hold was resolved by a refused note')
  }

  // 4b. Approve the first hold, reject the last, with ordinary notes.
  await page.getByLabel(/^Comment/).fill('reviewed: fixture credentials, approved')
  h.cur = 'approve'
  await page.getByRole('button', { name: 'Approve', exact: true }).click()
  await page.getByRole('alertdialog').waitFor()
  await page.getByRole('button', { name: 'Confirm approve' }).click()
  await page.getByText(/This hold is approved/).waitFor()
  await checkPage('hold 1 approved')

  await goto('reject (load)', dash(`holds/${encodeURIComponent(lastId)}`))
  await waitDetail()
  await page.getByLabel(/^Comment/).fill('real credentials in history, rejected')
  h.cur = 'reject'
  await page.getByRole('button', { name: 'Reject', exact: true }).click()
  await page.getByRole('alertdialog').waitFor()
  await page.getByRole('button', { name: 'Confirm reject' }).click()
  await page.getByText(/This hold is rejected/).waitFor()
  await checkPage('hold last rejected')

  // 5. Everything again after the decisions (resolved holds, new audit rows).
  await goto('holds (after decisions)', dash('holds'))
  await waitHolds()
  await checkPage('holds list (after decisions)')
  for (const [i, id] of HOLDS.entries()) {
    await goto(`hold ${i + 1} (after decisions)`, dash(`holds/${encodeURIComponent(id)}`))
    await page.getByRole('heading', { name: /^Findings \(\d+\)/ }).waitFor()
    await page.getByRole('heading', { name: 'Decision' }).waitFor()
    detailTexts.push(await checkPage(`hold ${i + 1} detail (after decisions)`))
  }
  await goto('audit (after decisions)', dash('audit'))
  auditPages = await auditViaPager('audit (after decisions)')
  await goto('overview (after decisions)', dash())
  await waitOverview()
  await checkPage('overview (after decisions)')

  // 6. The masked excerpts must really be on screen: not passing by showing nothing.
  const shown = detailTexts.join('\n')
  for (const [i, v] of VISIBLE.entries()) {
    if (!shown.includes(v)) fail('hold detail pages', `expected masked excerpt #${i} is not shown on any hold detail page`)
  }
  if (!/message withheld/.test(shown)) fail('hold detail pages', 'no commit shows the "message withheld" notice')

  // 7. Log out through the UI.
  h.cur = 'logout'
  await page.getByRole('button', { name: 'Log out' }).click()
  await page.locator('#pat').waitFor()
  await checkPage('login (after logout)')

  // 8. Positive control: the CSP really blocks inline code here, and the
  // violation listener really sees it (see dom-lib.mjs).
  selfTestResult = await h.cspSelfTest()
} catch (e) {
  fail(h.cur, `script error: ${String(e && e.message ? e.message : e).split('\n')[0]}`)
} finally {
  await Promise.allSettled(h.pending.splice(0))
  await browser.close()
}

// ---- end-of-run assertions and summary -------------------------------------------------

if (stats.pages.length > 0) {
  const want = ['/api/overview', '/api/holds', '/api/holds/:id', '/api/audit', '/api/session']
  for (const w of want) if (!stats.apiPaths.has(w)) fail('network', `no response was seen for ${w}: the response check ran on nothing`)
  if (stats.bodiesChecked < 20) fail('network', `only ${stats.bodiesChecked} response bodies were checked`)
  if (stats.documents < 5) fail('network', `only ${stats.documents} HTML documents were seen`)
}

const summary = {
  ok: failures.length === 0,
  forbiddenStrings: FORBIDDEN.length,
  pagesChecked: stats.pages.length,
  pages: stats.pages,
  auditPagesWalked: auditPages,
  responses: stats.responses,
  responseBodiesChecked: stats.bodiesChecked,
  responseBodiesUnreadable: stats.bodiesUnreadable,
  htmlDocuments: stats.documents,
  apiPaths: [...stats.apiPaths].sort(),
  consoleMessages: stats.consoleMessages,
  cspViolations: stats.cspViolations,
  cspSelfTest: selfTestResult,
  textChecks: stats.checks,
  cookies: cookies.map((c) => ({ name: c.name, httpOnly: c.httpOnly, sameSite: c.sameSite, secure: c.secure })),
  failures,
}
console.log(JSON.stringify(summary, null, 2))
if (failures.length) {
  console.error(`dom-redaction: ${failures.length} failure(s)`)
  process.exit(1)
}
