// Shared checking code of the browser DOM tests (dom-redaction.mjs for the
// reviewer dashboard, dom-public-demo.mjs for the public demo pages).
//
// createChecker() launches headless Chromium (playwright, the library) and
// returns a harness that records, for whatever the test then drives the page to
// do, every failure of these rules:
//
//   - no forbidden string (a raw secret, or a window of its hidden part) is in
//     the full HTML, in document.body.innerText, in form control values, in any
//     network response (URL, headers, body) or in any console message;
//   - the Content Security Policy is sent with every HTML document and nothing
//     violates it (no securitypolicyviolation event, no CSP console error, no
//     inline script/style/handler in the rendered DOM);
//   - browser storage is empty and document.cookie shows no cookie.
//
// Not part of the build: playwright is a devDependency only, and nothing under
// web/scripts is bundled into dist/ (vite builds from index.html alone).

import { existsSync } from 'node:fs'
import { chromium } from 'playwright'

/** Reads a required environment variable or exits 2. */
export function need(tag, name) {
  const v = process.env[name]
  if (!v) {
    console.error(`${tag}: ${name} is required`)
    process.exit(2)
  }
  return v
}

/**
 * @param {object} o
 * @param {string} o.tag            script name for messages
 * @param {string[]} o.forbidden    forbidden strings, reported by index
 * @param {string} [o.secretToken]  one more forbidden string, reported by label
 * @param {string} [o.tokenLabel]
 * @param {string} [o.chromiumPath] Chromium binary, instead of playwright's own
 * @param {string[]} o.cspNeedles   substrings every document's CSP must contain
 * @param {boolean} [o.cspEveryDocument] check the CSP header of every document
 *        response, whatever its status (default: only statuses below 300)
 * @param {boolean} [o.noScripts]   no <script> element at all, no "<script" or
 *        "javascript:" in any document body (default: only inline scripts are
 *        forbidden)
 * @param {Object<string,{src:string}>} [o.allowedScripts] with noScripts: the
 *        document paths that may carry exactly ONE script, and its src (a
 *        same-origin path). Such a page must have exactly one <script> element,
 *        in the DOM and in the raw HTML response, whose src resolves to that
 *        path on the page's own origin, with empty text content, and still no
 *        inline event handler attribute and no javascript: URL. Every other
 *        document keeps "no script at all".
 */
export async function createChecker(o) {
  const FORBIDDEN = o.forbidden
  /** The one script a document path may carry, or null: none at all. */
  const allowedScript = (pathname) => (o.noScripts && o.allowedScripts && o.allowedScripts[pathname]) || null
  const TOKEN = o.secretToken || ''
  const TOKEN_LABEL = o.tokenLabel || 'token'

  /** Replace every forbidden string (and the token) in text by its index. */
  function scrub(text) {
    let out = String(text)
    const order = FORBIDDEN.map((s, i) => [s, i]).sort((a, b) => b[0].length - a[0].length)
    for (const [s, i] of order) out = out.split(s).join(`[forbidden#${i}]`)
    return TOKEN ? out.split(TOKEN).join(`[${TOKEN_LABEL}]`) : out
  }

  /** Labels of forbidden strings present in text: "string #12" or the token label. */
  function findForbidden(text) {
    const hits = []
    for (let i = 0; i < FORBIDDEN.length; i++) if (text.includes(FORBIDDEN[i])) hits.push(`string #${i}`)
    if (TOKEN && text.includes(TOKEN)) hits.push(TOKEN_LABEL)
    return hits
  }

  const h = {
    /** Name of the page being worked on, for failure messages. */
    cur: 'startup',
    failures: [],
    stats: {
      pages: [],
      responses: 0,
      bodiesChecked: 0,
      bodiesUnreadable: 0,
      apiPaths: new Set(),
      documents: 0,
      consoleMessages: 0,
      cspViolations: 0,
      requestsFailed: 0,
      checks: 0,
      eventStreams: 0,
      eventSourceMessages: 0,
    },
    selfTest: false,
    selfTestViolations: [],
    pending: [],
    scrub,
    findForbidden,
  }

  h.fail = (where, message) => {
    const f = { page: where, message: scrub(message) }
    h.failures.push(f)
    console.error(`FAIL [${f.page}] ${f.message}`)
  }

  h.checkText = (where, what, text) => {
    h.stats.checks++
    for (const hit of findForbidden(text)) h.fail(where, `forbidden ${hit} found in ${what}`)
  }

  const launch = { headless: true }
  if (o.chromiumPath) {
    if (!existsSync(o.chromiumPath)) {
      console.error(`${o.tag}: PW_CHROMIUM_PATH does not exist`)
      process.exit(2)
    }
    launch.executablePath = o.chromiumPath
  }
  // ignoreHTTPSErrors: the public demo is reached through a TLS proxy with a
  // self-signed certificate; the dashboard is plain http, where it is moot.
  h.browser = await chromium.launch(launch)
  h.context = await h.browser.newContext({ deviceScaleFactor: 1, viewport: { width: 1280, height: 900 }, ignoreHTTPSErrors: true })
  h.context.setDefaultTimeout(15000)

  // Violations are recorded by an init script, which Playwright injects over CDP
  // (it is not page script, so the CSP does not apply to it). The binding keeps
  // the record on the Node side across full page loads.
  await h.context.exposeBinding('__recordCspViolation', (_src, v) => {
    if (h.selfTest) h.selfTestViolations.push(v)
    else {
      h.stats.cspViolations++
      h.fail(h.cur, `CSP violation: ${v.violatedDirective} blocked ${v.blockedURI || '(inline)'} at ${v.sourceFile || 'page'}:${v.lineNumber}`)
    }
  })
  await h.context.addInitScript(() => {
    document.addEventListener(
      'securitypolicyviolation',
      (e) => {
        try {
          window.__recordCspViolation({
            violatedDirective: e.violatedDirective,
            blockedURI: e.blockedURI,
            sourceFile: e.sourceFile,
            lineNumber: e.lineNumber,
          })
        } catch {
          /* binding not ready: the console check still catches it */
        }
      },
      true,
    )
  })

  const page = await h.context.newPage()
  h.page = page

  /**
   * Checks every server-sent event the browser receives (the id, the event name
   * and the data of each message, as Chromium parses them), the way response
   * bodies are checked for ordinary requests. Playwright cannot read the body
   * of a stream that is still open. Messages are kept in h.eventSource.
   */
  h.eventSource = []
  h.watchEventSource = async () => {
    const cdp = await h.context.newCDPSession(page)
    await cdp.send('Network.enable')
    cdp.on('Network.eventSourceMessageReceived', (m) => {
      h.stats.eventSourceMessages++
      h.eventSource.push({ id: m.eventId, event: m.eventName, data: m.data })
      const where = h.cur
      h.checkText(where, 'server-sent event (id, name, data)', [m.eventId, m.eventName, m.data].join('\n'))
    })
  }

  page.on('console', (msg) => {
    h.stats.consoleMessages++
    const text = msg.text()
    h.checkText(h.cur, `console ${msg.type()} message`, text)
    h.checkText(h.cur, 'console message location', msg.location().url || '')
    if (!h.selfTest && /content security policy/i.test(text)) h.fail(h.cur, `console mentions Content Security Policy: ${text.slice(0, 200)}`)
  })
  page.on('pageerror', (err) => {
    h.checkText(h.cur, 'uncaught page error', String(err.message || err))
    h.fail(h.cur, `uncaught page error: ${String(err.message || err).slice(0, 200)}`)
  })
  page.on('requestfailed', (req) => {
    h.stats.requestsFailed++
    const why = req.failure()?.errorText || ''
    if (!h.selfTest && /BLOCKED_BY_CSP/i.test(why)) h.fail(h.cur, `request blocked by CSP: ${req.url()}`)
  })
  page.on('response', (resp) => {
    const where = h.cur
    h.pending.push(handleResponse(resp, where).catch((e) => h.fail(where, `response handler: ${e.message}`)))
  })

  async function handleResponse(resp, where) {
    h.stats.responses++
    const url = new URL(resp.url())
    h.checkText(where, 'response URL', resp.url())
    const headers = resp.headers()
    h.checkText(where, `response headers of ${url.pathname}`, Object.entries(headers).map(([k, v]) => `${k}: ${v}`).join('\n'))
    if (url.pathname.startsWith('/api/')) h.stats.apiPaths.add(url.pathname.replace(/\/holds\/[^/]+/, '/holds/:id'))

    const isDoc = resp.request().resourceType() === 'document'
    if (isDoc && (o.cspEveryDocument || resp.status() < 300)) {
      h.stats.documents++
      const csp = headers['content-security-policy']
      if (!csp) h.fail(where, `HTML response ${url.pathname} has no Content-Security-Policy header`)
      else {
        for (const n of o.cspNeedles) if (!csp.includes(n)) h.fail(where, `CSP of ${url.pathname} lacks ${n}`)
        if (/unsafe-inline|unsafe-eval/.test(csp)) h.fail(where, `CSP of ${url.pathname} allows unsafe-inline or unsafe-eval`)
      }
    }

    if (resp.status() >= 300 && resp.status() < 400) return // redirects have no body
    if (/^text\/event-stream/i.test(headers['content-type'] || '')) {
      // A server-sent event stream has no end, so resp.body() would never
      // settle while it is open. Its messages are checked as they arrive, from
      // the browser's own parsing (see watchEventSource).
      h.stats.eventStreams++
      return
    }
    let buf
    try {
      buf = await resp.body()
    } catch {
      h.stats.bodiesUnreadable++
      return
    }
    h.stats.bodiesChecked++
    // latin1 keeps every byte visible, so binary bodies are scanned too.
    h.checkText(where, `response body of ${url.pathname}`, buf.toString('utf8'))
    h.checkText(where, `response body (latin1) of ${url.pathname}`, buf.toString('latin1'))
    if (o.noScripts && isDoc) {
      const src = buf.toString('utf8')
      const allow = allowedScript(url.pathname)
      if (!allow) {
        if (/<script/i.test(src)) h.fail(where, `HTML response ${url.pathname} contains a <script tag`)
      } else {
        // Exactly one script element: <script src="..." [defer]></script>, empty.
        const opens = src.match(/<script\b/gi) || []
        const whole = [...src.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)]
        if (opens.length !== 1 || whole.length !== 1) {
          h.fail(where, `HTML response ${url.pathname} has ${opens.length} <script tag(s), want exactly one`)
        } else {
          const [, attrs, text] = whole[0]
          const m = /\bsrc\s*=\s*"([^"]*)"/i.exec(attrs)
          if (!m || m[1] !== allow.src) h.fail(where, `the <script> of ${url.pathname} has src ${m ? m[1] : '(none)'}, want ${allow.src}`)
          if (text !== '') h.fail(where, `the <script> of ${url.pathname} is not empty (inline code)`)
        }
        if (/<[a-z][^>]*\son[a-z]+\s*=/i.test(src)) h.fail(where, `HTML response ${url.pathname} has an inline event handler attribute`)
      }
      if (/javascript:/i.test(src)) h.fail(where, `HTML response ${url.pathname} contains a javascript: URL`)
    }
  }

  h.settle = async ({ idle = true } = {}) => {
    await page.waitForLoadState('load')
    // idle: false for a page with an open event stream, which never goes idle.
    if (idle) {
      try {
        await page.waitForLoadState('networkidle', { timeout: 5000 })
      } catch {
        /* a slow idle is not a failure; the data waits are explicit */
      }
    }
    await Promise.allSettled(h.pending.splice(0))
  }

  async function dumpStorage() {
    return page.evaluate(async () => {
      const dump = (s) => {
        const o = {}
        for (let i = 0; i < s.length; i++) o[s.key(i)] = s.getItem(s.key(i))
        return o
      }
      let idb = []
      try {
        idb = (await indexedDB.databases()).map((d) => d.name)
      } catch {
        /* not available */
      }
      return { local: dump(localStorage), session: dump(sessionStorage), idb, cookie: document.cookie }
    })
  }

  /** Everything that must hold on every page, after its data has rendered. */
  h.checkPage = async (name, { ignoreFormValues = false, structure = true, idle = true } = {}) => {
    h.cur = name
    await h.settle({ idle })
    const html = await page.content()
    const innerText = await page.evaluate(() => document.body.innerText)
    const allow = allowedScript(new URL(page.url()).pathname)
    const dom = await page.evaluate((anyScript) => ({
      title: document.title,
      forms: [...document.querySelectorAll('input,textarea,select')].map((e) => e.value || ''),
      scripts: document.querySelectorAll(anyScript ? 'script' : 'script:not([src])').length,
      scriptInfo: [...document.querySelectorAll('script')].map((e) => ({
        src: e.getAttribute('src'),
        resolved: e.src ? { origin: new URL(e.src).origin, path: new URL(e.src).pathname + new URL(e.src).search } : null,
        text: e.textContent,
        attrs: [...e.attributes].map((a) => a.name),
      })),
      origin: location.origin,
      styleElements: document.querySelectorAll('style').length,
      styleAttrs: document.querySelectorAll('[style]').length,
      handlers: [...document.querySelectorAll('*')].flatMap((e) => [...e.attributes].filter((a) => /^on/i.test(a.name)).map((a) => a.name)),
      jsLinks: document.querySelectorAll('a[href^="javascript:" i],form[action^="javascript:" i]').length,
    }), !!o.noScripts)
    h.checkText(name, 'page HTML (page.content())', html)
    h.checkText(name, 'document.body.innerText', innerText)
    h.checkText(name, 'document.title', dom.title)
    h.checkText(name, 'page URL', page.url())
    if (!ignoreFormValues) h.checkText(name, 'form control values', dom.forms.join('\n'))

    const what = o.noScripts ? '<script> element(s) (the page must have no script at all)' : 'inline <script> element(s) in the DOM'
    if (structure && allow) {
      // One script, same origin, no inline code (see o.allowedScripts).
      const si = dom.scriptInfo
      if (si.length !== 1) h.fail(name, `${si.length} <script> element(s), want exactly one (${allow.src})`)
      else {
        const [sc] = si
        if (sc.src !== allow.src || !sc.resolved || sc.resolved.origin !== dom.origin || sc.resolved.path !== allow.src) {
          h.fail(name, `the <script> has src ${sc.src} (resolves to ${sc.resolved ? sc.resolved.origin + sc.resolved.path : 'nothing'}), want same-origin ${allow.src}`)
        }
        if (sc.text !== '') h.fail(name, 'the <script> element has inline text content')
        const extra = sc.attrs.filter((a) => a !== 'src' && a !== 'defer')
        if (extra.length) h.fail(name, `the <script> has unexpected attribute(s): ${extra.join(', ')}`)
      }
    } else if (structure && dom.scripts) h.fail(name, `${dom.scripts} ${what}`)
    if (structure && dom.styleElements) h.fail(name, `${dom.styleElements} <style> element(s) in the DOM`)
    if (structure && dom.styleAttrs) h.fail(name, `${dom.styleAttrs} element(s) with a style= attribute`)
    if (structure && dom.handlers.length) h.fail(name, `inline event handler attribute(s): ${[...new Set(dom.handlers)].join(', ')}`)
    if (structure && dom.jsLinks) h.fail(name, `${dom.jsLinks} javascript: URL(s)`)

    const st = await dumpStorage()
    const flat = JSON.stringify([st.local, st.session, st.idb])
    h.checkText(name, 'localStorage/sessionStorage/IndexedDB', flat)
    if (Object.keys(st.local).length || Object.keys(st.session).length || st.idb.length) {
      h.fail(name, `browser storage is not empty (localStorage keys ${Object.keys(st.local).length}, sessionStorage keys ${Object.keys(st.session).length}, IndexedDB ${st.idb.length}); the page stores nothing`)
    }
    if (st.cookie !== '') h.fail(name, 'document.cookie exposes a cookie to script (cookies must be HttpOnly)')

    h.stats.pages.push({ name, path: new URL(page.url()).pathname + new URL(page.url()).search })
    return innerText
  }

  /**
   * Positive control: the CSP really blocks inline code here, and the violation
   * listener really sees it. Violations in this block are expected.
   */
  h.cspSelfTest = async () => {
    h.selfTest = true
    h.cur = 'csp self-test'
    const result = await page.evaluate(() => {
      const s = document.createElement('script')
      s.textContent = 'window.__inlineRan = true'
      document.head.appendChild(s)
      const st = document.createElement('style')
      st.textContent = 'body{outline:5px solid red}'
      document.head.appendChild(st)
      return {
        inlineScriptRan: window.__inlineRan === true,
        inlineStyleApplied: getComputedStyle(document.body).outlineStyle === 'solid',
      }
    })
    await new Promise((r) => setTimeout(r, 300))
    h.selfTest = false
    if (result.inlineScriptRan) h.fail('csp self-test', 'an injected inline script RAN: the CSP is not enforced')
    if (result.inlineStyleApplied) h.fail('csp self-test', 'an injected inline <style> was applied: the CSP is not enforced')
    if (h.selfTestViolations.length === 0) h.fail('csp self-test', 'no securitypolicyviolation was recorded for the blocked inline script: the listener is blind')
    await Promise.allSettled(h.pending.splice(0))
    return { ...result, violationsSeen: h.selfTestViolations.length }
  }

  return h
}
