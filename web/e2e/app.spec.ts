import { readdirSync, readFileSync } from 'node:fs'

import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page } from '@playwright/test'

import { securityHeaders } from '../headers.js'

// Written out, not taken from headers.js: a change there must be made here too.
const expectedHeaders = {
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; " +
    "style-src 'self' 'sha256-38RhXrc7EdReTKsOm23ZPOCUgniTUUcjky8QOOrQx6o='; " +
    "img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; " +
    "base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; " +
    "trusted-types 'none'",
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
}

declare global {
  interface Window {
    violations: string[]
  }
}

/** Loads the page and returns what goes wrong on it: CSP violations, errors, other origins. */
async function open(page: Page, baseURL: string) {
  const errors: string[] = []
  page.on('pageerror', (error) => errors.push(error.message))
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(message.text())
  })
  page.on('request', (request) => {
    if (new URL(request.url()).origin !== baseURL) errors.push(`request to ${request.url()}`)
  })
  await page.addInitScript(() => {
    window.violations = []
    document.addEventListener('securitypolicyviolation', (event) => {
      window.violations.push(event.effectiveDirective)
    })
  })
  await page.goto('/')
  return {
    errors,
    violations: () => page.evaluate(() => window.violations),
  }
}

test('the build is served with exactly the expected security headers', async ({ request }) => {
  // No header more either: one that opens the page to other origins would be one more.
  expect(securityHeaders).toEqual(expectedHeaders)
  for (const path of ['/', '/missing.js']) {
    const sent = (await request.get(path)).headers()
    for (const [name, value] of Object.entries(expectedHeaders)) {
      expect(sent[name.toLowerCase()], `${name} of ${path}`).toBe(value)
    }
  }
})

test('the build works under the Content-Security-Policy', async ({ page, baseURL }) => {
  const seen = await open(page, baseURL!)
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Torngat')
  // A press, so that what React Aria injects on use is injected.
  const toggle = page.getByRole('button', { name: 'Dark theme' })
  await toggle.click()
  await expect(toggle).toHaveAttribute('aria-pressed', 'true')
  await expect(page.locator('html')).toHaveClass('dark')
  expect(await seen.violations()).toEqual([])
  expect(seen.errors).toEqual([])
  // No policy limits browser storage, and the lint does not read the dependencies.
  const stored = await page.evaluate(async () => ({
    cookie: document.cookie,
    local: localStorage.length,
    session: sessionStorage.length,
    databases: (await indexedDB.databases()).length,
    caches: (await caches.keys()).length,
  }))
  expect(stored).toEqual({ cookie: '', local: 0, session: 0, databases: 0, caches: 0 })
})

// The test above proves nothing unless a violation is seen when there is one.
test('a violation of the policy is seen', async ({ page, baseURL }) => {
  const seen = await open(page, baseURL!)
  await page.evaluate(() => {
    document.body.setAttribute('style', 'color: red')
    const style = document.createElement('style')
    style.append('body { color: red }')
    document.head.append(style)
    try {
      document.body.innerHTML = '<p></p>'
    } catch {
      // Trusted Types: refused with a TypeError, and reported.
    }
    try {
      const { trustedTypes } = window as unknown as {
        trustedTypes: { createPolicy: (name: string, rules: object) => unknown }
      }
      trustedTypes.createPolicy('any', {})
    } catch {
      // Refused and reported in the same way.
    }
  })
  await expect
    .poll(seen.violations)
    .toEqual(
      expect.arrayContaining([
        'style-src-attr',
        'style-src-elem',
        'require-trusted-types-for',
        'trusted-types',
      ]),
    )
})

for (const colorScheme of ['light', 'dark'] as const) {
  test(`the page has no accessibility violation, ${colorScheme}`, async ({ page }) => {
    await page.emulateMedia({ colorScheme })
    await page.goto('/')
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
    // axe runs through evaluate(), which the page's policy does not bind.
    const results = await new AxeBuilder({ page }).analyze()
    expect(results.violations).toEqual([])
  })
}

test('the built files hold no inline script or style and name no other origin', () => {
  const html = readFileSync('dist/index.html', 'utf8')
  expect(html).not.toMatch(/<style|\sstyle=|\son[a-z]+=|<script(?![^>]*\ssrc=)/i)
  const css = readdirSync('dist/assets')
    .filter((name) => name.endsWith('.css'))
    .map((name) => readFileSync(`dist/assets/${name}`, 'utf8'))
  expect(css.length).toBeGreaterThan(0)
  for (const file of [html, ...css]) {
    // Comments aside (Tailwind's licence line has its address).
    expect(file.replace(/\/\*[\s\S]*?\*\//g, '')).not.toMatch(/(https?:)?\/\/[\w-]+\./)
  }
})
