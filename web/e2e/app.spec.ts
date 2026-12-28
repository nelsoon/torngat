import { readdirSync, readFileSync } from 'node:fs'

import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page } from '@playwright/test'

import { consolePage, signInPage } from './played'

// Written out, not taken from sites.json: a change there must be made here too.
const everywhere = {
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Permissions-Policy': 'publickey-credentials-create=(), publickey-credentials-get=()',
  'Referrer-Policy': 'no-referrer',
  'Strict-Transport-Security': 'max-age=31536000',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
}
const ofAPage = {
  ...everywhere,
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; " +
    "style-src 'self' 'sha256-38RhXrc7EdReTKsOm23ZPOCUgniTUUcjky8QOOrQx6o='; " +
    "img-src 'self' data:; font-src 'self'; connect-src http://api.localhost:4173; " +
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'; " +
    "require-trusted-types-for 'script'; trusted-types 'none'",
}
const ofTheSignIn = {
  ...ofAPage,
  // It hands a code to a program on this computer, and a form to nobody else.
  'Content-Security-Policy': ofAPage['Content-Security-Policy'].replace(
    "form-action 'none'",
    'form-action http://127.0.0.1:*',
  ),
  'Permissions-Policy': 'publickey-credentials-create=(self), publickey-credentials-get=(self)',
}
/** Where an identity provider sends people back to. It asks that provider, wherever it is. */
const ofTheWayBack = {
  ...ofAPage,
  'Content-Security-Policy': ofAPage['Content-Security-Policy'].replace(
    'localhost:4173;',
    'localhost:4173 https:;',
  ),
}
/** What a server sends of itself. */
const ofTheServer = [
  'connection',
  'content-length',
  'content-type',
  'date',
  'keep-alive',
  'transfer-encoding',
]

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
  const check = async (host: string, path: string, expected: object) => {
    const sent = (await request.get(path, { headers: { host } })).headers()
    const wanted = Object.entries(expected).map(([name, value]) => [name.toLowerCase(), value])
    // No header more either: one that opens the page to other origins would be one more.
    for (const name of ofTheServer) delete sent[name]
    expect(sent, `${host}${path}`).toEqual(Object.fromEntries(wanted))
  }
  for (const path of ['/', '/missing.js']) {
    await check('signin.localhost', path, path === '/' ? ofTheSignIn : everywhere)
    await check('console.localhost', path, path === '/' ? ofAPage : everywhere)
  }
  await check('console.localhost', '/orgs/acme', ofAPage)
  for (const path of ['/sso/', '/sso/acme/corp', '/sso/acme/corp?code=x']) {
    await check('signin.localhost', path, ofTheWayBack)
  }
  for (const path of ['/sso', '/sso.html']) await check('signin.localhost', path, everywhere)
  await check('console.localhost', '/sso/acme/corp', everywhere)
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

// While controllers are updated, a page of one can ask another that has other files.
test('a page whose files are not there says what to do', async ({ page }) => {
  await page.route('**/assets/*', (route) => route.fulfill({ status: 404 }))
  for (const site of [signInPage, `${signInPage}/sso/acme/corp`, consolePage]) {
    await page.goto(site)
    await expect(page.getByText('If this text stays, load the page again.')).toBeVisible()
  }
})

test('the built files hold no inline script or style and name no other origin', () => {
  for (const [site, page] of [
    ['dist/sign-in', 'sign-in.html'],
    ['dist/sign-in', 'sso.html'],
    ['dist/application', 'index.html'],
  ]) {
    const html = readFileSync(`${site}/${page}`, 'utf8')
    expect(html).not.toMatch(/<style|\sstyle=|\son[a-z]+=|<script(?![^>]*\ssrc=)/i)
    const css = readdirSync(`${site}/assets`)
      .filter((name) => name.endsWith('.css'))
      .map((name) => readFileSync(`${site}/assets/${name}`, 'utf8'))
    expect(css.length).toBeGreaterThan(0)
    for (const file of [html, ...css]) {
      // Comments aside (Tailwind's licence line has its address).
      expect(file.replace(/\/\*[\s\S]*?\*\//g, '')).not.toMatch(/(https?:)?\/\/[\w-]+\./)
    }
  }
})
