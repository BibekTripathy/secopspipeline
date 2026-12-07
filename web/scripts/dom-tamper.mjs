// Browser DOM test for the audit chain tamper page of the PUBLIC demo
// (GET /demo/audit, POST /demo/audit/tamper): server-rendered, no JavaScript.
//
// It drives the real page in headless Chromium, behind the TLS proxy the Go test
// puts in front of `gateway serve` in demo mode (the shipped policy, real
// entries in the audit log, a real published anchor), and proves:
//
//   - the page has NO script at all (not even the landing page's feed.js), no
//     style element or attribute, no inline handler, and carries exactly the
//     strict default Content-Security-Policy of every non-landing page (EXPECT.csp,
//     taken from /demo/upstream by the Go test; no script-src);
//   - it is usable from the keyboard alone. This script never calls click(),
//     fill() or selectOption() on the form. It Tabs to each control and asserts
//     that the control became document.activeElement, picks an entry with
//     ArrowDown in the select, picks the field with ArrowDown / ArrowUp, types
//     the new value, chooses the mode with the arrow keys on the radio group
//     and submits with Enter (edit) or Space (recompute) on the button. The
//     focused submit button has a visible focus indicator (:focus-visible, an
//     outline that is not "none");
//   - edit run: exactly one block (the one for the chosen entry) is marked
//     link-broken, its border and its explanation are the page's red (the
//     computed colour equals the --bad custom property, and it is red-dominant,
//     and a block that is not broken does not have it), it says "broken" in
//     words, and its one sentence carries two different 64-hex hashes: the one
//     stored (the real entry's hash) and the one recomputed (computed by the Go
//     test, independently of the page);
//   - recompute run: the rewritten copy verifies on its own, and the anchor the
//     gateway really published catches it: the block of the anchored entry is
//     red with the published and the new hash;
//   - on /demo/audit and on both result pages no forbidden string (corpus
//     secrets, visitor hashes, ref names, push ids, revisions, repo names,
//     decision notes) is in the HTML, the text, a form value, any network
//     response or the console, and nothing violates the CSP (dom-lib.mjs).
//
// Run by test/e2e/dashboard_dom_tamper_test.go
// (TestDashboardDOMRedactionTamper). Not part of the build.
//
// Inputs (environment):
//   PUBLIC_URL        origin of the TLS proxy
//   SECRETS_FILE      JSON array of forbidden strings
//   EXPECT_FILE       JSON:
//     csp             the exact CSP header of every non-landing page
//     entries         [{seq, hash}] the real log, oldest first (all shown)
//     edit            {k, field, value, recomputed}: the edit run
//     recompute       {k, field, value, published, now}: the recompute run;
//                     published is the real hash of the newest entry, now the
//                     hash that entry gets after the rewrite
//   PW_CHROMIUM_PATH  optional: a Chromium binary to launch
//
// Output: a JSON summary on stdout. Exit 0 on success; on failure exit 1 with
// lines on stderr naming the page and the forbidden string's INDEX.

import { readFileSync } from 'node:fs'
import { createChecker, need as needVar } from './dom-lib.mjs'

const need = (name) => needVar('dom-tamper', name)
const die = (msg) => {
  console.error(`dom-tamper: ${msg}`)
  process.exit(2)
}

const BASE = need('PUBLIC_URL').replace(/\/+$/, '')
const FORBIDDEN = JSON.parse(readFileSync(need('SECRETS_FILE'), 'utf8'))
const EXPECT = JSON.parse(readFileSync(need('EXPECT_FILE'), 'utf8'))
const CHROMIUM = process.env.PW_CHROMIUM_PATH || ''

if (!Array.isArray(FORBIDDEN) || FORBIDDEN.length === 0 || FORBIDDEN.some((s) => typeof s !== 'string' || s === '')) {
  die('SECRETS_FILE must be a non-empty JSON array of non-empty strings')
}
if (!EXPECT.csp || EXPECT.csp.includes('script-src')) die('EXPECT_FILE.csp must be the strict default policy')
if (!Array.isArray(EXPECT.entries) || EXPECT.entries.length < 6) die('EXPECT_FILE.entries needs the whole log (at least 6 entries)')
for (const k of ['edit', 'recompute']) if (!EXPECT[k] || !EXPECT[k].k || !EXPECT[k].value || !EXPECT[k].field) die(`EXPECT_FILE.${k} needs k, field and value`)
const N = EXPECT.entries.length
const HEX64 = /^[0-9a-f]{64}$/
const hashOf = (seq) => (EXPECT.entries.find((e) => e.seq === seq) || {}).hash

const h = await createChecker({
  tag: 'dom-tamper',
  forbidden: FORBIDDEN,
  chromiumPath: CHROMIUM,
  cspNeedles: ["default-src 'none'", "style-src 'self'", "form-action 'self'"],
  cspEveryDocument: true,
  // No script at all, and NO allowedScripts entry: unlike the landing page, the
  // audit pages must carry none.
  noScripts: true,
})
const { page, browser, failures, stats, fail } = h

// Every document response: its CSP header, for the exact comparison below.
const docs = []
page.on('response', (resp) => {
  if (resp.request().resourceType() === 'document') {
    docs.push({ path: new URL(resp.url()).pathname, status: resp.status(), csp: resp.headers()['content-security-policy'] || '' })
  }
})

const summaryFacts = { focusOrder: [], edit: null, recompute: null, focusIndicator: null }

// ---- keyboard helpers ----------------------------------------------------------------

const describeActive = () =>
  page.evaluate(() => {
    const e = document.activeElement
    return {
      tag: e ? e.tagName : '',
      id: (e && e.id) || '',
      type: (e && e.type) || '',
      text: e && e.tagName === 'BUTTON' ? e.textContent.trim() : '',
      value: e && 'value' in e ? e.value : '',
      checked: e && 'checked' in e ? e.checked : null,
    }
  })

/** Presses Tab until the control with this id is the active element. */
async function tabTo(id, name, max = 20) {
  const visited = []
  for (let i = 0; i < max; i++) {
    await page.keyboard.press('Tab')
    const a = await describeActive()
    if (a.id === id) return { visited, active: a }
    visited.push(a)
  }
  fail(name, `Tab never reached #${id} in ${max} presses (visited ${visited.map((v) => v.tag + (v.id ? '#' + v.id : '')).join(', ')})`)
  throw new Error(`cannot reach #${id}`)
}

/** One Tab, and the control that gets the focus must be this one. */
async function tabExpect(want, name) {
  await page.keyboard.press('Tab')
  const a = await describeActive()
  const ok = want.id ? a.id === want.id : a.tag === want.tag
  if (!ok) {
    fail(name, `after Tab the active element is ${a.tag}#${a.id}, want ${want.id ? '#' + want.id : want.tag}`)
    throw new Error(`focus did not move to ${want.id || want.tag}`)
  }
  summaryFacts.focusOrder.push(want.id || want.tag.toLowerCase())
  return a
}

/** The submit button has the focus: a visible, non-"none" focus indicator. */
async function checkFocusIndicator(name) {
  const r = await page.evaluate(() => {
    const b = document.activeElement
    const sel = document.getElementById('tamper-seq')
    const cs = getComputedStyle(b)
    return {
      tag: b.tagName,
      focusVisible: b.matches(':focus-visible'),
      outlineStyle: cs.outlineStyle,
      outlineWidth: parseFloat(cs.outlineWidth),
      outlineColor: cs.outlineColor,
      otherOutline: getComputedStyle(sel).outlineStyle, // an unfocused control has none
    }
  })
  if (r.tag !== 'BUTTON') fail(name, `the focused element is ${r.tag}, want the submit button`)
  if (!r.focusVisible) fail(name, 'the keyboard-focused submit button does not match :focus-visible')
  if (r.outlineStyle === 'none' || !(r.outlineWidth >= 2)) fail(name, `no visible focus indicator on the submit button (outline ${r.outlineStyle} ${r.outlineWidth}px)`)
  if (/rgba\(\s*0,\s*0,\s*0,\s*0\s*\)|transparent/.test(r.outlineColor)) fail(name, `the focus outline is transparent (${r.outlineColor})`)
  if (r.otherOutline !== 'none') fail(name, `an unfocused control has an outline (${r.otherOutline}), so the indicator proves nothing`)
  summaryFacts.focusIndicator = { outlineStyle: r.outlineStyle, outlineWidth: r.outlineWidth, outlineColor: r.outlineColor }
}

/**
 * Opens /demo/audit and fills the form by keyboard alone. mode is 'edit' (the
 * default radio stays) or 'recompute' (ArrowDown on the radio group). Returns
 * with the submit button focused, nothing pressed yet.
 */
async function fillByKeyboard(name, { k, field, value, mode }) {
  h.cur = `${name} (load)`
  await page.goto(BASE + '/demo/audit', { waitUntil: 'load' })
  await h.checkPage(`${name} (load)`)
  // The page of the intact log: a green banner, every block, one anchor line.
  const intact = await page.evaluate(() => ({
    banner: (document.querySelector('p.chain-status') || {}).className || '',
    bannerText: (document.querySelector('p.chain-status') || {}).textContent || '',
    anchorLines: [...document.querySelectorAll('p.anchor-line')].map((e) => e.textContent),
    blocks: document.querySelectorAll('li.block').length,
    broken: document.querySelectorAll('li.block.link-broken').length,
    seqs: [...document.querySelectorAll('#tamper-seq option')].map((o) => o.value),
  }))
  if (!/\bchain-ok\b/.test(intact.banner) || !intact.bannerText.startsWith(`Chain verifies: ${N} entries`)) fail(name, `banner is "${intact.bannerText}" (${intact.banner}), want the green banner for ${N} entries`)
  if (intact.blocks !== N || intact.broken !== 0) fail(name, `${intact.blocks} blocks (${intact.broken} broken), want ${N} and none broken`)
  if (intact.anchorLines.length !== 1 || !intact.anchorLines[0].startsWith('Matches the anchor published at ')) {
    fail(name, `anchor lines ${JSON.stringify(intact.anchorLines)}, want one "Matches the anchor published at ..." line before tampering`)
  }

  // Tab from the top of the page to the first form control: only the four nav links come first.
  const { visited, active } = await tabTo('tamper-seq', name)
  if (visited.length !== 4 || visited.some((v) => v.tag !== 'A')) fail(name, `before the form, Tab visited ${JSON.stringify(visited.map((v) => v.tag))}, want four links`)
  summaryFacts.focusOrder = ['tamper-seq']
  if (active.tag !== 'SELECT') fail(name, `#tamper-seq is a ${active.tag}, want a select`)

  // Entry: ArrowDown moves down the options (oldest first).
  const presses = intact.seqs.indexOf(String(k))
  if (presses < 0) {
    fail(name, `entry ${k} is not offered (${intact.seqs.join(',')})`)
    throw new Error('entry not offered')
  }
  for (let i = 0; i < presses; i++) await page.keyboard.press('ArrowDown')
  const seqNow = await describeActive()
  if (seqNow.id !== 'tamper-seq' || seqNow.value !== String(k)) fail(name, `after ${presses} ArrowDown the entry is "${seqNow.value}", want ${k}`)

  // Field: down to repo, up again to verdict (or to the wanted field).
  await tabExpect({ id: 'tamper-field' }, name)
  await page.keyboard.press('ArrowDown')
  if ((await describeActive()).value !== 'repo') fail(name, 'ArrowDown in the field select did not choose repo')
  await page.keyboard.press('ArrowUp')
  const fieldNow = await describeActive()
  if (fieldNow.value !== field) fail(name, `the field is "${fieldNow.value}", want ${field}`)

  // Value: typed.
  const valueCtl = await tabExpect({ id: 'tamper-value' }, name)
  if (valueCtl.tag !== 'INPUT' || valueCtl.type !== 'text') fail(name, `#tamper-value is ${valueCtl.tag}[${valueCtl.type}]`)
  await page.keyboard.type(value)
  if ((await describeActive()).value !== value) fail(name, 'the typed value is not in the input')

  // Mode: Tab lands on the checked radio; an arrow key moves along the group.
  const radio = await tabExpect({ id: 'tamper-mode-edit' }, name)
  if (!radio.checked || radio.type !== 'radio') fail(name, 'the "Edit one entry" radio is not the checked default')
  if (mode === 'recompute') {
    await page.keyboard.press('ArrowDown')
    const r2 = await describeActive()
    if (r2.id !== 'tamper-mode-recompute' || !r2.checked) fail(name, `ArrowDown on the radios left ${r2.id} (checked ${r2.checked}), want #tamper-mode-recompute checked`)
    const edit = await page.evaluate(() => document.getElementById('tamper-mode-edit').checked)
    if (edit) fail(name, 'both radios are checked')
    summaryFacts.focusOrder.push('tamper-mode-recompute (arrow)')
  }

  // The submit button.
  const btn = await tabExpect({ tag: 'BUTTON' }, name)
  if (btn.text !== 'Tamper with the copy') fail(name, `the button reads "${btn.text}"`)
  await checkFocusIndicator(name)
  return intact
}

/** Presses key on the focused submit button and waits for the result page. */
async function submitWith(key, name) {
  h.cur = `${name} (submit)`
  await Promise.all([page.waitForURL(/\/demo\/audit\/tamper$/, { waitUntil: 'load' }), page.keyboard.press(key)])
}

// ---- reading the result ---------------------------------------------------------------

const hexToRgb = (hex) => {
  const m = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(hex)
  return m ? [parseInt(m[1], 16), parseInt(m[2], 16), parseInt(m[3], 16)] : null
}
const cssRgb = (s) => {
  const m = /^rgba?\(\s*(\d+),\s*(\d+),\s*(\d+)/.exec(s)
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null
}

async function readResult() {
  return page.evaluate(() => {
    const bad = getComputedStyle(document.documentElement).getPropertyValue('--bad').trim()
    const blocks = [...document.querySelectorAll('li.block')].map((li) => ({
      cls: li.className,
      seq: (li.querySelector('.seq') || {}).textContent || '',
      text: li.innerText,
      border: getComputedStyle(li).borderTopColor,
      borderStyle: getComputedStyle(li).borderTopStyle,
      noteColor: li.querySelector('.block-note') ? getComputedStyle(li.querySelector('.block-note')).color : '',
      note: li.querySelector('.block-note') ? li.querySelector('.block-note').innerText : '',
    }))
    const alerts = [...document.querySelectorAll('p.result[role="alert"]')].map((p) => p.innerText)
    return { bad, blocks, alerts, banners: document.querySelectorAll('p.chain-status').length }
  })
}

/** The red of a broken block: --bad, as computed, in the border and the sentence. */
function checkRed(name, res, br) {
  const want = hexToRgb(res.bad)
  if (!want) {
    fail(name, `--bad is "${res.bad}", not a #rrggbb colour this test can compare`)
    return
  }
  const border = cssRgb(br.border)
  const note = cssRgb(br.noteColor)
  const same = (a, b) => a && b && a[0] === b[0] && a[1] === b[1] && a[2] === b[2]
  if (!same(border, want)) fail(name, `the broken block's border is ${br.border}, want the --bad colour rgb(${want})`)
  if (!same(note, want)) fail(name, `the broken block's sentence is ${br.noteColor}, want the --bad colour rgb(${want})`)
  if (br.borderStyle === 'none') fail(name, 'the broken block has no border')
  const redDominant = (c) => c && c[0] > c[1] + 40 && c[0] > c[2] + 40
  if (!redDominant(want) || !redDominant(border) || !redDominant(note)) fail(name, `the colours are not red-dominant: --bad ${want}, border ${border}, sentence ${note}`)
  // Contrast: a block that is not broken is not that red.
  const other = res.blocks.find((b) => !/\blink-broken\b/.test(b.cls))
  if (other && same(cssRgb(other.border), want)) fail(name, 'a block that is not broken has the --bad border too, so the colour proves nothing')
  return { bad: res.bad, border: br.border, sentence: br.noteColor }
}

// ---- the run ------------------------------------------------------------------------------

try {
  // 1. Edit one entry, by keyboard only; submit with Enter.
  {
    const name = 'edit run'
    const c = EXPECT.edit
    await fillByKeyboard(name, { k: c.k, field: c.field, value: c.value, mode: 'edit' })
    await submitWith('Enter', name)
    await h.checkPage(`${name} (result)`)
    const res = await readResult()
    const broken = res.blocks.filter((b) => /\blink-broken\b/.test(b.cls))
    if (res.blocks.length !== N) fail(name, `${res.blocks.length} blocks on the result, want ${N}`)
    if (res.blocks.some((b) => /\blink-uncaught\b/.test(b.cls))) fail(name, 'a block is marked uncaught in edit mode')
    if (broken.length !== 1) {
      fail(name, `${broken.length} broken blocks, want exactly one`)
    } else {
      const br = broken[0]
      if (br.seq !== `Entry ${c.k}`) fail(name, `the broken block is "${br.seq}", want "Entry ${c.k}"`)
      if (!/\bbroken\b/.test(br.text)) fail(name, 'the broken block does not say "broken" in words')
      const colours = checkRed(name, res, br)
      const m = /^broken: Entry (\d+)'s contents no longer match its stored hash: stored ([0-9a-f]{64}), recomputed ([0-9a-f]{64})\.$/.exec(br.note.trim())
      if (!m) fail(name, `the explanation is "${br.note}", not the one sentence with two hashes`)
      else {
        const [, k, stored, recomputed] = m
        if (Number(k) !== c.k) fail(name, `the sentence is about entry ${k}, want ${c.k}`)
        if (!HEX64.test(stored) || !HEX64.test(recomputed) || stored === recomputed) fail(name, 'the two hashes are not two different 64-hex values')
        if (stored !== hashOf(c.k)) fail(name, `the stored hash is not the real entry ${c.k}'s hash`)
        if (recomputed !== c.recomputed) fail(name, `the recomputed hash is not the one the test computed on its own`)
        if (res.alerts.length !== 1 || !res.alerts[0].includes(br.note.replace(/^broken: /, '').trim())) fail(name, `the alert is ${JSON.stringify(res.alerts)}, want the same sentence`)
        summaryFacts.edit = { k: Number(k), stored, recomputed, colours }
      }
    }
    if (res.banners !== 0) fail(name, 'the result page still shows the real chain banner')
    if (!(await page.locator('li.block.link-broken').first().isVisible())) fail(name, 'the broken block is not visible')
  }

  // 2. The smarter attacker, by keyboard only; mode by ArrowDown on the radios,
  //    submit with Space. The anchor line was on the page before submitting.
  {
    const name = 'recompute run'
    const c = EXPECT.recompute
    const intact = await fillByKeyboard(name, { k: c.k, field: c.field, value: c.value, mode: 'recompute' })
    const anchorAt = /published at ([0-9-]+ [0-9:]+ UTC) \(entry (\d+)\)/.exec(intact.anchorLines[0] || '')
    if (!anchorAt || Number(anchorAt[2]) !== N) fail(name, `the anchor line "${intact.anchorLines[0]}" does not cover entry ${N}`)
    await submitWith('Space', name)
    await h.checkPage(`${name} (result)`)
    const res = await readResult()
    const broken = res.blocks.filter((b) => /\blink-broken\b/.test(b.cls))
    if (res.blocks.some((b) => /\blink-uncaught\b/.test(b.cls))) fail(name, 'a block is marked uncaught, but the anchor covers every entry')
    if (broken.length !== 1) {
      fail(name, `${broken.length} broken blocks, want exactly one (the anchored entry ${N})`)
    } else {
      const br = broken[0]
      if (br.seq !== `Entry ${N}`) fail(name, `the broken block is "${br.seq}", want "Entry ${N}"`)
      if (!/\bbroken\b/.test(br.text)) fail(name, 'the broken block does not say "broken" in words')
      const colours = checkRed(name, res, br)
      const m = /^broken: Entry (\d+) no longer has the hash the gateway published at ([0-9-]+ [0-9:]+ UTC): published ([0-9a-f]{64}), now ([0-9a-f]{64})\.$/.exec(br.note.trim())
      if (!m) fail(name, `the explanation is "${br.note}", not the one sentence with two hashes`)
      else {
        const [, k, at, published, now] = m
        if (Number(k) !== N) fail(name, `the sentence is about entry ${k}, want ${N}`)
        if (anchorAt && at !== anchorAt[1]) fail(name, `published at ${at}, the page said ${anchorAt[1]} before the submit`)
        if (published === now) fail(name, 'the published and the new hash are equal')
        if (published !== c.published || published !== hashOf(N)) fail(name, `the published hash is not the real entry ${N}'s hash`)
        if (now !== c.now) fail(name, 'the new hash is not the one the test computed on its own')
        summaryFacts.recompute = { k: Number(k), published, now, colours }
      }
    }
    if (res.alerts.length !== 1 || !res.alerts[0].startsWith('The rewritten copy verifies on its own: every later hash was recomputed.')) {
      fail(name, `the alert is ${JSON.stringify(res.alerts)}, want it to say the rewritten copy verifies on its own`)
    }
  }

  // 3. The Content-Security-Policy of the audit documents is exactly the strict
  //    default (the one every non-landing page has), with no script-src.
  h.cur = 'csp'
  const auditDocs = docs.filter((d) => d.path === '/demo/audit' || d.path === '/demo/audit/tamper')
  if (auditDocs.length < 4) fail('csp', `only ${auditDocs.length} audit documents were seen, want at least 4`)
  for (const d of auditDocs) {
    if (d.csp !== EXPECT.csp) fail('csp', `${d.path} (${d.status}) has CSP "${d.csp}", want exactly "${EXPECT.csp}"`)
    if (d.csp.includes('script-src')) fail('csp', `${d.path} has a script-src`)
  }

  // 4. Positive control: the CSP really blocks inline code on this page.
  var selfTestResult = await h.cspSelfTest()
} catch (e) {
  fail(h.cur, `script error: ${String(e && e.message ? e.message : e).split('\n')[0]}`)
} finally {
  await Promise.allSettled(h.pending.splice(0))
  await browser.close()
}

if (stats.pages.length > 0) {
  if (stats.bodiesChecked < 8) fail('network', `only ${stats.bodiesChecked} response bodies were checked`)
  if (stats.documents < 4) fail('network', `only ${stats.documents} HTML documents were seen`)
}

const summary = {
  ok: failures.length === 0,
  forbiddenStrings: FORBIDDEN.length,
  pagesChecked: stats.pages.length,
  pages: stats.pages,
  responses: stats.responses,
  responseBodiesChecked: stats.bodiesChecked,
  htmlDocuments: stats.documents,
  consoleMessages: stats.consoleMessages,
  cspViolations: stats.cspViolations,
  cspSelfTest: typeof selfTestResult === 'undefined' ? null : selfTestResult,
  textChecks: stats.checks,
  keyboard: summaryFacts,
  failures,
}
console.log(JSON.stringify(summary, null, 2))
if (failures.length) {
  console.error(`dom-tamper: ${failures.length} failure(s)`)
  process.exit(1)
}
