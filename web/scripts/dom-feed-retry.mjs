// Browser test of the live feed's recovery from a refused event stream, for the
// public demo's landing page (feed.js). EventSource retries a network error by
// itself, but FAILS for good (readyState CLOSED) on a response that is not 200
// with text/event-stream, such as the 503 of a full feed; feed.js then has to
// open a new EventSource itself. Run by TestDashboardDOMRedactionFeedRecovers.
//
// Phase A: the Go test holds the visitor's only stream slot, so the page's
//   stream gets 503. The page must say "Live feed unavailable...", then, once
//   the Go test frees the slot, reconnect by itself, say "Live" and show the
//   replayed events, and show a new event pushed afterwards.
// Phase B: the Go test cuts the stream and the next request is answered with a 503 by the
//   browser's own routing. The page must say unavailable again, then recover
//   when the 503 stops, WITHOUT doubling the items the server replays.
//
// The server renders data-retry-ms only when asked to; this script adds it to
// the landing document (page.route), standing in for that option, so the
// retry takes about a second instead of 30.
//
// Inputs (environment): PUBLIC_URL, SYNC_DIR (ready-<step> / <step>-done files
// shared with the Go test), RETRY_MS, EXPECT_INITIAL (events replayed on first
// connect), PW_CHROMIUM_PATH (optional).
// Exit 0 on success; on failure exit 1 with a line per failure on stderr.

import { existsSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { chromium } from 'playwright'
import { need as needVar } from './dom-lib.mjs'

const need = (n) => needVar('dom-feed-retry', n)
const BASE = need('PUBLIC_URL').replace(/\/+$/, '')
const SYNC_DIR = need('SYNC_DIR')
const RETRY_MS = Number(need('RETRY_MS'))
const INITIAL = Number(need('EXPECT_INITIAL'))
const failures = []
const fail = (m) => { failures.push(m); console.error(`dom-feed-retry: FAIL ${m}`) }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

const launch = { headless: true }
if (process.env.PW_CHROMIUM_PATH) launch.executablePath = process.env.PW_CHROMIUM_PATH
const browser = await chromium.launch(launch)
const context = await browser.newContext({ ignoreHTTPSErrors: true })
context.setDefaultTimeout(15000)
const page = await context.newPage()
const pageErrors = []
page.on('pageerror', (e) => pageErrors.push(String(e.message)))
await page.addInitScript(() => {
  window.__csp = []
  document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(e.violatedDirective))
})

// Stands in for the server option that renders data-retry-ms.
await page.route(BASE + '/', async (route) => {
  const res = await route.fetch()
  const body = (await res.text()).replace('<ol id="feed"', `<ol id="feed" data-retry-ms="${RETRY_MS}"`)
  await route.fulfill({ response: res, body })
})

const conn = () => page.locator('#feed-conn').innerText()
const items = () => page.evaluate(() => [...document.querySelectorAll('#feed > li.feed-item')].map((li) => li.className))

async function until(what, fn, ms = 20000) {
  const end = Date.now() + ms
  for (;;) {
    const v = await fn()
    if (v) return v
    if (Date.now() > end) {
      fail(`timed out after ${ms} ms waiting for ${what} (status "${await conn()}", ${(await items()).length} items)`)
      throw new Error(`timeout: ${what}`)
    }
    await sleep(100)
  }
}

async function handOff(step) {
  writeFileSync(join(SYNC_DIR, `ready-${step}`), '')
  await until(`the Go test to finish "${step}"`, () => existsSync(join(SYNC_DIR, `${step}-done`)), 90000)
}

try {
  // Phase A: a 503 from the server.
  await page.goto(BASE + '/', { waitUntil: 'load' })
  const attr = await page.getAttribute('#feed', 'data-retry-ms')
  if (attr !== String(RETRY_MS)) fail(`data-retry-ms is ${attr}, want ${RETRY_MS}`)
  await until('the unavailable status', async () => (await conn()).startsWith('Live feed unavailable'))
  if ((await items()).length !== 0) fail('items are shown while the feed is unavailable')
  await handOff('release')
  await until('"Live" after the slot was freed', async () => (await conn()) === 'Live')
  await until(`${INITIAL} replayed items`, async () => (await items()).length >= INITIAL)
  if ((await items()).length !== INITIAL) fail(`the feed shows ${(await items()).length} items after recovery, want ${INITIAL}`)
  await handOff('push1')
  await until('the pushed event', async () => (await items()).length === INITIAL + 1)
  if (!(await items())[0].includes('feed-released')) fail('the newest item is not feed-released')

  // Phase B: cut the stream, refuse the next requests with 503, then stop.
  await context.route(BASE + '/demo/events', (route) =>
    route.fulfill({ status: 503, headers: { 'Retry-After': '30', 'Content-Type': 'text/plain' }, body: 'live feed is full, try again shortly' }))
  await handOff('cut') // the Go test closes the proxy's connections
  await until('the unavailable status again', async () => (await conn()).startsWith('Live feed unavailable'), 30000)
  await context.unroute(BASE + '/demo/events')
  await until('"Live" after the second recovery', async () => (await conn()) === 'Live')
  await sleep(1000) // let any replay finish
  const after = (await items()).length
  if (after !== INITIAL + 1) fail(`after a manual reconnect the feed shows ${after} items, want ${INITIAL + 1} (replayed events must not be added twice)`)
  await handOff('push2')
  await until('the second pushed event', async () => (await items()).length === INITIAL + 2)

  const csp = await page.evaluate(() => window.__csp)
  if (csp.length) fail(`CSP violations: ${csp.join(', ')}`)
  if (pageErrors.length) fail(`page errors: ${pageErrors.join('; ')}`)
} catch (e) {
  if (!failures.length) fail(`script error: ${String(e && e.message ? e.message : e).split('\n')[0]}`)
} finally {
  await browser.close()
}
console.log(JSON.stringify({ ok: failures.length === 0, failures }))
process.exit(failures.length ? 1 : 0)
