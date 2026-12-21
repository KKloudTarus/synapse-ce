// Walks every static screen in a real browser, captures a screenshot at desktop and phone width,
// and records the things a screenshot cannot show: console errors, failed requests, a missing page
// heading, and horizontal overflow at phone width.
//
// Requires the dev server and a backend the token is valid for:
//
//   VITE_API_PROXY_TARGET=http://localhost:8080 pnpm dev
//   UI_AUDIT_TOKEN=<api token> pnpm ui:audit
//   UI_AUDIT_TOKEN=<api token> UI_AUDIT_THEME=dark pnpm ui:audit
//
// Without a valid token the app renders its sign-in screen on every route, and the audit says so
// rather than reporting 64 clean screens.
import { chromium } from '@playwright/test'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const BASE = process.env.UI_AUDIT_BASE ?? 'http://localhost:5173'
// A screenshot of a live tenant shows its findings, hosts, asset names and roster. A fixed path
// under /tmp is world-readable on a shared machine and can be pre-created as a symlink, so the
// default is a fresh 0700 directory and a caller who wants a stable path opts in explicitly.
const OUT = process.env.UI_AUDIT_OUT ?? mkdtempSync(join(tmpdir(), 'uiaudit-'))
// The dev server proxies /api to the real backend, so the audit needs a real token: a fake one
// walks 64 copies of the sign-in page and reports them as clean.
// A screen that pulls a large document over a slow link needs longer than a local backend does:
// an engagement's scan result is measured in megabytes, and against a remote server it can take
// 25 seconds to arrive. With the default budget the capture ran before the data landed and the
// Supply Chain tab was photographed showing its "run a scan" prompt on an engagement that had one.
const NAV_TIMEOUT = Number(process.env.UI_AUDIT_NAV_TIMEOUT ?? 25000)
const SETTLE_TIMEOUT = Number(process.env.UI_AUDIT_SETTLE_TIMEOUT ?? 15000)
const TOKEN = process.env.UI_AUDIT_TOKEN ?? ''
if (!TOKEN) {
  console.error('set UI_AUDIT_TOKEN to a token the backend accepts')
  process.exit(1)
}
// web/src/main.tsx resolves the theme from localStorage['synapse-theme'] before the first render
// and defaults to light, so a sweep that sets nothing only ever photographs the light theme. Each
// theme is its own run: sweeping both in one pass doubles the wall clock, and the two reports are
// read separately anyway.
const THEME = process.env.UI_AUDIT_THEME ?? 'light'
if (THEME !== 'light' && THEME !== 'dark') {
  console.error(`UI_AUDIT_THEME must be light or dark, got ${THEME}`)
  process.exit(1)
}

// Callers pass UI_ROUTES to sweep detail screens and their sub-tabs, which is where most of the
// dashboard actually lives; the list below is the default top-level sweep.
const ROUTES = process.env.UI_ROUTES ? JSON.parse(process.env.UI_ROUTES) : [
  '/dashboard',
  '/engagements',
  '/engagements/new',
  '/assessment-cycles',
  '/assets',
  '/code-quality',
  '/code-quality/gates',
  '/code-quality/profiles',
  '/fleet',
  '/fleet/agents',
  '/fleet/hosts',
  '/fleet/coverage-windows',
  '/fleet/workloads',
  '/fleet/asset-graph',
  '/fleet/incidents',
  '/blueteam/response',
  '/rules',
  '/ownership',
  '/settings',
  '/settings/team',
  '/settings/integrations',
  '/settings/integrations/ci',
  '/settings/connectors',
  '/settings/privacy',
  '/settings/relationships',
  '/settings/config',
  '/settings/sla',
  '/settings/offensive-policy',
  '/settings/alerting',
  '/settings/regional',
  '/settings/ownership',
  '/ai-triage/reviews',
  '/ai-triage/observability',
  '/vulnerability-intelligence',
]

const VIEWPORTS = [
  { name: 'desktop', width: 1440, height: 900 },
  { name: 'phone', width: 390, height: 844 },
]

mkdirSync(OUT, { recursive: true })

const browser = await chromium.launch()
const findings = []
// Every /api/v1 request the app makes while the sweep drives it. This is what the product really
// calls, so it needs no static extraction: a path built from a helper or behind a generic call
// signature is recorded the same as a literal one.
const apiCalls = new Set()

for (const viewport of VIEWPORTS) {
  const context = await browser.newContext({
    viewport: { width: viewport.width, height: viewport.height },
    deviceScaleFactor: 1,
  })
  // The app gates every screen behind a token held in sessionStorage. Without this the audit walks
  // 64 copies of the sign-in page and reports them as clean.
  // Scoped to the origin under test: addInitScript runs in every page and frame the context
  // loads, so an unguarded write would hand a working API token to any other origin the app
  // ever embeds or redirects to.
  await context.addInitScript(({ token, origin, theme }) => {
    if (location.origin !== origin) return
    sessionStorage.setItem('synapse.token', token)
    // Written before the module that reads it, so the first paint is already in the right theme
    // and no screen is captured mid-switch.
    try { localStorage.setItem('synapse-theme', theme) } catch { /* site data blocked */ }
  }, { token: TOKEN, origin: new URL(BASE).origin, theme: THEME })
  for (const route of ROUTES) {
    const page = await context.newPage()
    const consoleErrors = []
    const failedRequests = []
    const absentReads = []
    // Chromium probes /favicon.ico on every navigation whatever the page declares, so its 404 is
    // browser behaviour and not something on the screen. Left in, it flagged all 150 screens and
    // buried the findings that matter.
    // The client probes the cookie-session endpoint before falling back to the bearer token, and
    // that route is only registered when OIDC is configured, so it answers 404 on every page load
    // of a deployment without it. The response handler below already exempts it for that reason;
    // the console said it anyway, which flagged all 150 screens and buried the real findings.
    // The URL is in location(), not the text: a failed subresource reads only as
    // "Failed to load resource: ... 404 (Not Found)".
    const expected404 = /\/api\/auth\/session$/
    page.on('console', (m) => {
      if (m.type() !== 'error') return
      const at = m.location()?.url ?? ''
      if (expected404.test(at)) return
      // Chromium logs "Failed to load resource: 404" for a read the screen renders as its empty
      // state, which is the same absence the response handler below files separately. Left in, it
      // marked every engagement screen as having something to look at, for four reads that are
      // working as designed.
      if (at.includes('/api/v1') && /\b404\b/.test(m.text())) return
      consoleErrors.push(m.text().slice(0, 200))
    })
    page.on('pageerror', (e) => consoleErrors.push(`pageerror: ${String(e).slice(0, 200)}`))
    page.on('request', (r) => {
      const u = new URL(r.url(), BASE)
      if (u.pathname.startsWith('/api/v1')) apiCalls.add(`${r.method()} ${u.pathname}`)
    })
    page.on('requestfailed', (r) => {
      const url = r.url()
      // An aborted request is the AbortController doing its job when a screen unmounts or a fetch
      // is superseded; it is not a failure the user ever sees.
      const why = r.failure()?.errorText ?? ''
      if (url.includes('/api/') && !why.includes('ERR_ABORTED')) {
        failedRequests.push(`${r.method()} ${url.replace(BASE, '')} (${why})`)
      }
    })
    // A non-2xx answer is what actually reaches the screen, so record those too.
    page.on('response', (r) => {
      const url = r.url()
      if (url.includes('/api/') && r.status() >= 400 && !url.endsWith('/api/auth/session')) {
        // A 404 from a tenant-scoped read is this engagement having none of that thing, and several
        // screens render it as their empty state on purpose: no imported SBOM, no published source,
        // no threat model, no Assessment Cycle. Recording it as a failure put four lines on every
        // engagement screen and buried the failures that are not absence. Kept, and separated.
        const bucket = r.status() === 404 ? absentReads : failedRequests
        bucket.push(`HTTP ${r.status()} ${r.request().method()} ${url.replace(BASE, '')}`)
      }
    })

    const slug = route.replace(/\//g, '_') || '_root'
    let loadError = null
    try {
      await page.goto(BASE + route, { waitUntil: 'networkidle', timeout: NAV_TIMEOUT })
    } catch (e) {
      loadError = String(e).slice(0, 160)
    }
    // Let late fetches settle without failing the run when a stream keeps the network busy.
    await page.waitForTimeout(1200)

    // networkidle is not "the screen has rendered": a tab that mounts its own fetch after hydration
    // is still drawing a spinner when the network has gone quiet. A screenshot taken then documents
    // the loading state, which is how a "Loading…" frame was published as the Risk Stories screen.
    // Wait for the main region to stop saying it is loading, then record it if it never stops.
    let stillLoading = false
    try {
      await page.waitForFunction(() => {
        const main = document.querySelector('main') ?? document.body
        if (main.querySelector('[aria-busy="true"], [role="progressbar"]')) return false
        return !/^\s*(Loading|Đang tải)\b/im.test(main.innerText ?? '')
      }, null, { timeout: SETTLE_TIMEOUT })
    } catch {
      stillLoading = true
    }
    // A screen that settles late still needs a beat for the rendered content to paint.
    await page.waitForTimeout(600)

    const probe = await page.evaluate(() => {
      const doc = document.documentElement
      // Scoped to the main region, as ui-probe already does. Over the whole document the sidebar's
      // per-group <h2> is always present, so "this screen has no heading" could never be true and
      // the headings recorded were the navigation labels rather than anything about the screen.
      const main = document.querySelector('main') ?? document.body
      const headings = [...main.querySelectorAll('h1, h2')].map((h) => h.textContent?.trim() ?? '').filter(Boolean)
      // Elements whose right edge is past the viewport are what make a phone scroll sideways.
      const overflowing = [...document.querySelectorAll('body *')]
        .filter((el) => {
          const r = el.getBoundingClientRect()
          return r.width > 0 && r.right > doc.clientWidth + 2
        })
        .slice(0, 5)
        .map((el) => `${el.tagName.toLowerCase()}.${String(el.className).split(' ').slice(0, 3).join('.')}`.slice(0, 110))
      // A child wider than its parent is a broken layout even when the page does not scroll. The
      // parent clips it, so the document never grows and a page-level check reports the screen as
      // clean. That is how a progress bar drawn at 700% of its own track, from a denominator taken
      // off the wrong row, ran off the side of its card through 150 captured screens unnoticed.
      const overflowsParent = [...main.querySelectorAll('*')]
        .filter((el) => {
          const parent = el.parentElement
          if (!parent) return false
          const style = getComputedStyle(el)
          // Absolute and fixed elements are positioned against an ancestor deliberately.
          if (style.position === 'absolute' || style.position === 'fixed') return false
          const r = el.getBoundingClientRect()
          const pr = parent.getBoundingClientRect()
          if (!(r.width > 0 && r.width > pr.width + 2)) return false
          // Being wider than the parent is only a bug when something actually clips it. A wide
          // table in its own horizontal scroller is reachable by scrolling; a full-bleed bar that
          // negative-margins past its parent's padding is reachable because nothing clips it, and
          // the page-level sideways-scroll check above catches the case where the page grows. Walk
          // up and report only what a clipping ancestor cuts off, which is the content a user
          // cannot get to by any means. Without this the check reported every wide table and every
          // full-bleed bar, and buried the cases that are genuinely unreachable.
          for (let a = parent; a && a !== document.documentElement; a = a.parentElement) {
            const ox = getComputedStyle(a).overflowX
            if (ox === 'auto' || ox === 'scroll') return false
            if (ox === 'hidden' || ox === 'clip') {
              const ar = a.getBoundingClientRect()
              // A one-pixel clipping box is the visually-hidden pattern: a native control kept
              // operable for assistive technology under a custom-drawn one. Clipping it is the
              // whole point.
              if (ar.width <= 1 || ar.height <= 1) return false
              const cut = r.right > ar.right + 2 || r.left < ar.left - 2
              if (!cut) return false
              // Clipped on purpose, with the whole value still available: an ellipsis says the text
              // continues, and a title attribute hands over the full string. A 32-character id in a
              // fixed-width column is the common case and is not a defect. What remains is text cut
              // off with no ellipsis and no way to read the rest.
              // The ellipsis, like the title, is usually set on the box that clips rather than on
              // the text inside it: `truncate` on the row, a plain span within. An ellipsis is the
              // platform's "there is more here", and every truncated row in this app opens to the
              // full record, so it is an affordance rather than lost content.
              for (let t = el; t; t = t.parentElement) {
                if (getComputedStyle(t).textOverflow === 'ellipsis') return false
                if (t === a) break
              }
              // The title may sit on the row rather than on the clipped span, and often does:
              // hovering anywhere in the row is what hands over the full value.
              if (el.closest('[title]')) return false
              return true
            }
          }
          return false
        })
        .slice(0, 5)
        .map((el) => `${el.tagName.toLowerCase()}.${String(el.className).split(' ').slice(0, 3).join('.')}`.slice(0, 110))
      // A button under aria-hidden is out of the accessibility tree, so "no accessible name" is
      // what it is meant to be and counting it buries the buttons that are genuinely unnamed. The
      // rule that does apply to it is the opposite one, checked next: it must not be focusable.
      const hiddenFromAT = (el) => el.closest('[aria-hidden="true"]') !== null
      const buttonsWithoutName = [...document.querySelectorAll('button')]
        .filter((b) => !hiddenFromAT(b))
        .filter((b) => !(b.textContent ?? '').trim() && !b.getAttribute('aria-label') && !b.getAttribute('title') && !b.getAttribute('aria-labelledby'))
        .length
      // WAI-ARIA forbids a focusable element inside aria-hidden: a keyboard user tabs onto a
      // control that reports no name and no role, which is worse than either alone. `inert` is the
      // exception, and the important one: it removes a subtree from the tab order as well as from
      // the accessibility tree, which is exactly what a closed drawer wants and what the mobile
      // navigation does. tabIndex still reads 0 inside an inert subtree, so without this the check
      // reported the closed drawer on all 150 screens and buried anything real.
      const focusableUnderAriaHidden = [...document.querySelectorAll('[aria-hidden="true"] a[href], [aria-hidden="true"] button, [aria-hidden="true"] input, [aria-hidden="true"] select, [aria-hidden="true"] textarea, [aria-hidden="true"] [tabindex]')]
        .filter((el) => el.tabIndex >= 0 && !el.closest('[inert]'))
        .slice(0, 5)
        .map((el) => `${el.tagName.toLowerCase()}.${String(el.className).split(' ').slice(0, 2).join('.')}`.slice(0, 90))
      // A screen that catches its own exception and renders it as text passes every other check
      // here: no console error, no failed request. That is how an Integrations screen showing
      // "Cannot read properties of null (reading 'map')" was captured and reported as clean.
      const shown = (main.innerText ?? '').replace(/\s+/g, ' ')
      const renderedError = [
        /Cannot read propert(y|ies)/i, /undefined is not/i, /is not a function/i,
        /Something went wrong/i, /\bTypeError\b/, /\bReferenceError\b/, /internal error/i,
      ].map((re) => shown.match(re)?.[0]).filter(Boolean)
      return {
        renderedError,
        scrollsSideways: doc.scrollWidth > doc.clientWidth + 2 || main.scrollWidth > main.clientWidth + 2,
        shellOverflow: main.id === 'main-content' &&
          (main.getBoundingClientRect().bottom > innerHeight + 1 || doc.scrollHeight > innerHeight + 1),
        overflowing,
        overflowsParent,
        headings: headings.slice(0, 3),
        buttonsWithoutName,
        focusableUnderAriaHidden,
        bodyText: (document.body.innerText ?? '').replace(/\s+/g, ' ').trim().slice(0, 160),
      }
    })

    // The app scrolls inside a container, not the document, so the document is exactly as tall as
    // the viewport and fullPage alone still captured only the first screen: every published
    // screenshot stopped at the fold. Grow the viewport to the tallest inner scroll height first,
    // so the capture holds the whole screen.
    const contentHeight = await page.evaluate(() => {
      // The page-level scroller only. An inner panel that sets its own max-height is meant to
      // scroll inside the page, and growing the viewport never reveals it: those heights are
      // written in vh, so the panel grows with the viewport and the measurement chases itself.
      // Taking the tallest descendant instead of the page scroller drove the Settings capture to
      // the 8000px cap for a screen whose own content is under a thousand pixels tall.
      const main = document.querySelector('main')
      if (!main) return document.documentElement.scrollHeight
      // The chrome around the scroller (sidebar header, tab bar) still has to fit above it.
      return main.scrollHeight + (window.innerHeight - main.clientHeight)
    })
    // Capped: a virtualised table can report a scrollHeight no screenshot should try to hold.
    // Recorded when it bites, so a truncated capture is visible rather than silently short.
    const SHOT_CAP = 12000
    const shotHeight = Math.min(Math.max(contentHeight, viewport.height), SHOT_CAP)
    const captureTruncated = contentHeight > SHOT_CAP ? contentHeight : 0
    if (shotHeight > viewport.height) {
      await page.setViewportSize({ width: viewport.width, height: shotHeight })
      await page.waitForTimeout(700)
    }
    await page.screenshot({ path: `${OUT}/${THEME}-${viewport.name}${slug}.png`, fullPage: true })
    if (shotHeight > viewport.height) {
      await page.setViewportSize({ width: viewport.width, height: viewport.height })
    }

    if (/Sign in with your organization|Welcome back/.test(probe.bodyText)) {
      probe.headings = []
      probe.bodyText = 'NOT SIGNED IN: ' + probe.bodyText
    }
    findings.push({
      route,
      viewport: viewport.name,
      theme: THEME,
      loadError,
      stillLoading,
      captureTruncated,
      consoleErrors: [...new Set(consoleErrors)].slice(0, 4),
      failedRequests: [...new Set(failedRequests)].slice(0, 4),
      absentReads: [...new Set(absentReads)].slice(0, 4),
      ...probe,
    })
    await page.close()
  }
  await context.close()
}

await browser.close()
writeFileSync(`${OUT}/findings.json`, JSON.stringify(findings, null, 2))
writeFileSync(`${OUT}/api-calls.json`, JSON.stringify([...apiCalls].sort(), null, 2))

const problems = findings.filter(
  (f) => f.loadError || f.renderedError?.length || f.stillLoading || f.captureTruncated || f.consoleErrors.length || f.failedRequests.length || f.scrollsSideways || f.shellOverflow || f.overflowsParent?.length || !f.headings.length || f.buttonsWithoutName > 0 || f.focusableUnderAriaHidden?.length,
)
console.log(`distinct API routes exercised: ${apiCalls.size} (written to ${OUT}/api-calls.json)`)
console.log(`screens visited: ${findings.length} (${ROUTES.length} routes x ${VIEWPORTS.length} viewports, ${THEME} theme)`)
console.log(`screens with something to look at: ${problems.length}\n`)
// A sweep that found problems must be able to fail a pipeline, not just print.
process.exitCode = problems.length ? 1 : 0
for (const p of problems) {
  console.log(`${p.viewport.padEnd(7)} ${p.route}`)
  if (p.loadError) console.log(`    load error: ${p.loadError}`)
  if (p.renderedError?.length) console.log(`    ERROR ON SCREEN: ${p.renderedError.join(' | ')}`)
  if (p.stillLoading) console.log(`    STILL LOADING after 15s; the screenshot shows a spinner, not the screen`)
  if (p.captureTruncated) console.log(`    capture truncated: content is ${p.captureTruncated}px, screenshot holds 12000px`)
  if (!p.headings.length) console.log(`    no h1/h2 heading; body starts: "${p.bodyText.slice(0, 80)}"`)
  if (p.scrollsSideways) console.log(`    scrolls sideways; widest: ${p.overflowing.join(' | ')}`)
  if (p.shellOverflow) console.log('    the main region or outer document extends below the viewport')
  if (p.overflowsParent?.length) console.log(`    wider than its container (clipped, so the page does not scroll): ${p.overflowsParent.join(' | ')}`)
  if (p.buttonsWithoutName) console.log(`    ${p.buttonsWithoutName} button(s) with no accessible name`)
  if (p.focusableUnderAriaHidden?.length) console.log(`    focusable inside aria-hidden (a tab stop with no name or role): ${p.focusableUnderAriaHidden.join(' | ')}`)
  for (const e of p.consoleErrors) console.log(`    console: ${e}`)
  for (const r of p.failedRequests) console.log(`    request failed: ${r}`)
  for (const r of p.absentReads ?? []) console.log(`    absent (the screen renders this as empty): ${r}`)
}
