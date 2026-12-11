// Records the reviewer side of the demo: sign in with the review token, open
// the held push, read the masked finding, approve it, look at the overview.
//
// Environment: ADMIN_URL, REVIEW_TOKEN_FILE, VIDEO_DIR; optional
// PW_CHROMIUM_PATH (a Chromium binary instead of Playwright's own).
// Prints the recorded video's path. Exits non-zero on any failure. The token
// is read from its file, typed into the password field and never logged.

import { existsSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))

// Playwright comes from web/node_modules when it is there, else a plain import.
async function loadPlaywright() {
  const webDir = resolve(here, '../../web')
  try {
    const req = createRequire(resolve(webDir, 'package.json'))
    return await import(pathToFileURL(req.resolve('playwright')).href)
  } catch {
    return await import('playwright')
  }
}

function need(name) {
  const v = process.env[name]
  if (!v) {
    console.error(`dashboard.mjs: ${name} is required`)
    process.exit(2)
  }
  return v
}

const ADMIN_URL = need('ADMIN_URL').replace(/\/+$/, '')
const TOKEN_FILE = need('REVIEW_TOKEN_FILE')
const VIDEO_DIR = need('VIDEO_DIR')
const NOTE = "AWS's documented example key id, not a credential"
const PAUSE = Number(process.env.PAUSE_MS || 1000)
const pause = (ms = PAUSE) => new Promise((r) => setTimeout(r, ms))

const { chromium } = await loadPlaywright().then((m) => m.default ?? m)
const launch = { headless: true }
if (process.env.PW_CHROMIUM_PATH) {
  if (!existsSync(process.env.PW_CHROMIUM_PATH)) {
    console.error('dashboard.mjs: PW_CHROMIUM_PATH does not exist')
    process.exit(2)
  }
  launch.executablePath = process.env.PW_CHROMIUM_PATH
}

const browser = await chromium.launch(launch)
let video
let failed = false
try {
  const context = await browser.newContext({
    viewport: { width: 1100, height: 700 },
    recordVideo: { dir: VIDEO_DIR, size: { width: 1100, height: 700 } },
  })
  context.setDefaultTimeout(15000)
  const page = await context.newPage()
  video = page.video()

  // Sign in. The token goes straight from its file into the password field.
  await page.goto(`${ADMIN_URL}/dashboard/`, { waitUntil: 'load' })
  const pat = page.locator('#pat')
  await pat.waitFor()
  await pause(1000)
  await pat.fill(readFileSync(TOKEN_FILE, 'utf8').trim())
  await pause(1000)
  await page.getByRole('button', { name: 'Sign in' }).click()

  await page.getByRole('link', { name: 'Held pushes', exact: true }).first().waitFor()
  await pause()
  await page.getByRole('link', { name: 'Held pushes', exact: true }).first().click()
  await page.getByRole('heading', { name: 'Held pushes', level: 1 }).waitFor()
  await pause()

  const row = page.locator('tbody tr a').first()
  if ((await row.count()) === 0) throw new Error('no held push to approve')
  await row.click()
  await page.getByRole('heading', { name: 'Decision' }).waitFor()
  await pause()

  // Findings (masked), then the decision form.
  await page.getByText(/AKIA\*+MPLE/).first().scrollIntoViewIfNeeded()
  await pause(1800)
  const comment = page.getByLabel(/Comment/)
  await comment.scrollIntoViewIfNeeded()
  await comment.pressSequentially(NOTE, { delay: 25 })
  await pause(800)
  await page.getByRole('button', { name: 'Approve', exact: true }).click()
  const dialog = page.getByRole('alertdialog')
  await dialog.waitFor()
  await pause(1500)
  await dialog.getByRole('button', { name: /approve/i }).click()
  await page.getByText(/This hold is approved/).waitFor()
  await pause(1500)

  await page.getByRole('link', { name: 'Overview', exact: true }).first().click()
  await page.getByText('Approved', { exact: true }).first().waitFor()
  await pause(2000)
} catch (err) {
  failed = true
  console.error(`dashboard.mjs: ${err.message}`)
} finally {
  await browser.close() // flushes the video
}
if (failed || !video) process.exit(1)
console.log(await video.path())
