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
//   - there is no script anywhere, except ONE on the landing page "/": the
//     live feed's same-origin /static/feed.js. "/" must have exactly one
//     <script> element (in the DOM and in the raw HTML response) whose src
//     resolves to that file on the page's own origin and whose text is empty;
//     every other page has no <script> at all. No page has an inline event
//     handler attribute or a javascript: URL. (This is a requirement change,
//     not a weaker test: the user asked for a live feed with EventSource.);
//   - the landing page DOES show AWS's two documented example values (they are
//     meant to be there, so they are not forbidden strings), and nothing that
//     was blocked is shown anywhere.
//
// With the feed: the landing page is opened and kept open while the Go test
// pushes (see SYNC_DIR), and the script waits for the feed list to show the new
// items (classes feed-held and feed-released, the verdict words, a <time>), for
// the list to stay at 20 items after many events, and, after `gateway demo
// reset` run by the Go test, for the cleared list and "The demo was just
// reset." Every server-sent event the browser receives is checked for the
// forbidden strings too (Playwright cannot read the body of an open stream, so
// the messages come from Chromium's own parsing, over CDP).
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
//     feed            {initial, classes, heldRule, bulk}: the landing page's
//                     feed must replay `initial` items with these verdict
//                     classes ({held: n, ...}); the Go test then pushes one
//                     held push (rule heldRule) and one clean push, then
//                     `bulk` clean pushes
//   SYNC_DIR          a directory shared with the Go test: the script writes
//                     ready-<step> and waits for <step>-done (see feedPhase)
//   PW_CHROMIUM_PATH  optional: a Chromium binary to launch
//
// Output: a JSON summary on stdout. Exit 0 on success. On any failure exit 1
// with lines on stderr naming the page and the forbidden string's INDEX in
// SECRETS_FILE; the secret itself is never printed.

import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { createChecker, need as needVar } from './dom-lib.mjs'

const need = (name) => needVar('dom-public-demo', name)
const die = (msg) => {
  console.error(`dom-public-demo: ${msg}`)
  process.exit(2)
}

const BASE = need('PUBLIC_URL').replace(/\/+$/, '')
const FORBIDDEN = JSON.parse(readFileSync(need('SECRETS_FILE'), 'utf8'))
const EXPECT = JSON.parse(readFileSync(need('EXPECT_FILE'), 'utf8'))
const SYNC_DIR = need('SYNC_DIR')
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
const FEED = EXPECT.feed
if (!FEED || !(FEED.initial > 0) || !FEED.classes || !FEED.heldRule || !(FEED.bulk >= 10)) die('EXPECT_FILE.feed needs initial, classes, heldRule and bulk >= 10')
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
  // The one exception to "no script at all": the live feed on the landing page.
  allowedScripts: { '/': { src: '/static/feed.js' } },
})
const { page, context, browser, failures, stats, fail, checkText, checkPage } = h
await h.watchEventSource()

const texts = {} // page name -> innerText, for the end-of-run assertions
let selfTestResult = null
let cookies = []

/** Loads path, runs every check on it and returns the page's innerText. */
async function visit(name, path) {
  h.cur = name
  await page.goto(BASE + path, { waitUntil: 'load' })
  return look(name, path === '/')
}

// onLanding: the page has an open event stream and never goes network-idle.
async function look(name, onLanding = false) {
  const text = await checkPage(name, { idle: !onLanding })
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

// ---- the live feed -------------------------------------------------------------------

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

/** Polls fn until it returns a truthy value; fails (and throws) at the deadline. */
async function until(what, fn, ms = 20000) {
  const end = Date.now() + ms
  for (;;) {
    const v = await fn()
    if (v) return v
    if (Date.now() > end) {
      fail(h.cur, `timed out after ${ms} ms waiting for ${what}`)
      throw new Error(`timeout: ${what}`)
    }
    await sleep(100)
  }
}

/** Hands a step to the Go test and waits for it to say it is done. */
async function handOff(step) {
  writeFileSync(join(SYNC_DIR, `ready-${step}`), '')
  await until(`the Go test to finish "${step}"`, () => existsSync(join(SYNC_DIR, `${step}-done`)), 90000)
}

const feedItems = () =>
  page.evaluate(() =>
    [...document.querySelectorAll('#feed > li.feed-item')].map((li) => {
      const t = li.querySelector('time')
      return {
        cls: li.className,
        text: (li.querySelector('.feed-text') || {}).textContent || '',
        time: t ? { datetime: t.getAttribute('datetime'), text: t.textContent } : null,
      }
    }),
  )
const feedNote = () => page.evaluate(() => document.getElementById('feed-note').textContent)
const hasClass = (it, c) => it.cls.split(/\s+/).includes(c)

async function feedPhase() {
  // The landing page, with the feed replayed from the 10 events so far.
  h.cur = 'landing (feed)'
  await page.goto(BASE + '/', { waitUntil: 'load' })
  await until('the feed to say Live', async () => (await page.locator('#feed-conn').innerText()) === 'Live')
  const initial = await until(`${FEED.initial} replayed feed items`, async () => {
    const its = await feedItems()
    return its.length >= FEED.initial ? its : null
  })
  if (initial.length !== FEED.initial) fail(h.cur, `the feed replayed ${initial.length} items, want ${FEED.initial}`)
  for (const [c, n] of Object.entries(FEED.classes)) {
    const got = initial.filter((it) => hasClass(it, `feed-${c}`)).length
    if (got !== n) fail(h.cur, `the feed shows ${got} feed-${c} items, want ${n}`)
  }
  for (const it of initial) {
    if (!it.time || Number.isNaN(Date.parse(it.time.datetime))) fail(h.cur, `a feed item has no valid <time>: ${JSON.stringify(it.time)}`)
  }
  // Every check of every page, now with the feed populated and the script running.
  await look('landing (feed populated)', true)

  // A held push and a clean push appear, newest first, while the page is open.
  h.cur = 'feed update'
  await handOff('push')
  const two = await until('a released and a held item at the top of the feed', async () => {
    const its = await feedItems()
    return its.length === Math.min(20, FEED.initial + 2) && hasClass(its[0], 'feed-released') && hasClass(its[1], 'feed-held') ? its : null
  })
  const label = await page.evaluate((rule) => {
    const dts = [...document.querySelectorAll('#rule-labels dt')]
    const dt = dts.find((d) => d.textContent === rule)
    return dt && dt.nextElementSibling ? dt.nextElementSibling.textContent : null
  }, FEED.heldRule)
  if (!label) fail(h.cur, `the landing page has no label for rule ${FEED.heldRule}`)
  if (!two[0].text.includes('released')) fail(h.cur, `the released item reads "${two[0].text}"`)
  if (label && two[1].text !== `${label} · held for review`) fail(h.cur, `the held item reads "${two[1].text}", want "${label} · held for review"`)
  for (const it of two.slice(0, 2)) {
    const age = it.time ? Date.now() - Date.parse(it.time.datetime) : NaN
    if (!(age >= -60000 && age < 120000)) fail(h.cur, `a new item's <time> is ${JSON.stringify(it.time)}`)
    if (!it.time || !/^(just now|\d+s ago)$/.test(it.time.text)) fail(h.cur, `a new item's <time> text is ${JSON.stringify(it.time)}`)
  }
  await look('landing (after a push)', true)

  // Many events: the list never grows past 20 items.
  h.cur = 'feed cap'
  await page.evaluate(() => {
    window.__feedAdded = 0
    window.__feedMax = 0
    const list = document.getElementById('feed')
    new MutationObserver((ms) => {
      for (const m of ms) window.__feedAdded += m.addedNodes.length
      window.__feedMax = Math.max(window.__feedMax, list.children.length)
    }).observe(list, { childList: true })
  })
  const before = (await feedItems()).length
  await handOff('bulk')
  await until(`${FEED.bulk} more items added`, () => page.evaluate((n) => window.__feedAdded >= n, FEED.bulk))
  const capped = await feedItems()
  const max = await page.evaluate(() => window.__feedMax)
  if (capped.length !== Math.min(20, before + FEED.bulk)) fail(h.cur, `the feed has ${capped.length} items, want ${Math.min(20, before + FEED.bulk)}`)
  if (capped.length > 20 || max > 20) fail(h.cur, `the feed grew to ${Math.max(capped.length, max)} items, the cap is 20`)
  if (before + FEED.bulk <= 20) fail(h.cur, 'the test never pushed past the cap of 20 items')
  await look('landing (feed at its cap)', true)

  // Reset: the list is cleared and says why.
  h.cur = 'feed reset'
  await handOff('reset')
  await until('the feed to be cleared', async () => (await feedItems()).length === 0)
  await until('the reset notice', async () => (await feedNote()) === 'The demo was just reset.')
  if (!(await page.locator('#feed li.feed-empty').count())) fail(h.cur, 'the cleared feed does not show its empty line')
  await look('landing (after reset)', true)

  // And the stream keeps working: a push after the reset shows up.
  h.cur = 'feed after reset'
  await handOff('post')
  const post = await until('one released item after the reset', async () => {
    const its = await feedItems()
    return its.length === 1 && hasClass(its[0], 'feed-released') ? its : null
  })
  if ((await feedNote()) !== '') fail(h.cur, `the reset notice is still shown after a new event: "${await feedNote()}"`)
  if (!post[0].time) fail(h.cur, 'the new item has no <time>')
  await look('landing (after reset and a push)', true)

  // What the browser itself received over the stream.
  const msgs = h.eventSource
  const resets = msgs.filter((m) => m.event === 'reset')
  const want = FEED.initial + 2 + FEED.bulk + 1
  if (msgs.filter((m) => m.event !== 'reset').length < want) fail(h.cur, `the browser received ${msgs.length} stream messages, want at least ${want} events`)
  if (resets.length < 1 || resets.some((m) => m.data !== '{}')) fail(h.cur, 'the browser did not receive a reset event with data {}')
  if (stats.eventStreams < 1) fail(h.cur, 'no text/event-stream response was seen')

  // Leave the landing page: the self-test below injects a script, which the
  // landing page's Trusted Types policy would refuse before the CSP got a say.
  await visit('holds list (after reset)', '/demo/holds')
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

  // 6b. The live feed: the landing page stays open while the Go test pushes,
  // then resets the demo.
  await feedPhase()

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
  eventStreams: stats.eventStreams,
  eventSourceMessages: stats.eventSourceMessages,
  textChecks: stats.checks,
  cookies: cookies.map((c) => ({ name: c.name, httpOnly: c.httpOnly, sameSite: c.sameSite, secure: c.secure })),
  failures,
}
console.log(JSON.stringify(summary, null, 2))
if (failures.length) {
  console.error(`dom-public-demo: ${failures.length} failure(s)`)
  process.exit(1)
}
