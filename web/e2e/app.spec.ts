import { readdirSync, readFileSync } from 'node:fs'

import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page } from '@playwright/test'

import { contentSecurityPolicy } from '../headers.js'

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
  const response = await page.goto('/')
  expect(response?.headers()['content-security-policy']).toBe(contentSecurityPolicy)
  return {
    errors,
    violations: () => page.evaluate(() => window.violations),
  }
}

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
  })
  await expect
    .poll(seen.violations)
    .toEqual(
      expect.arrayContaining(['style-src-attr', 'style-src-elem', 'require-trusted-types-for']),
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
