import { expect, test } from '@playwright/test'

const signInPage = 'https://signin.example.com'
const consolePage = 'https://console.example.com'

test('a person of the identity provider: in, out and in again', async ({ page }) => {
  const press = (name: string) => page.getByRole('button', { name, exact: true }).click()
  const signIn = async () => {
    await page.goto('about:blank')
    await page.goto(`${signInPage}/#acme`)
    await press('Sign in with your company account')
    await press('Go to idp.test')
    await expect(page).toHaveURL(`${consolePage}/orgs/acme`)
  }
  await signIn()
  await expect(page.getByText('ann, of corp')).toBeVisible()
  expect(await page.evaluate(() => document.cookie)).toBe('')
  await press('Sign out')
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('You are signed out of acme')

  await signIn()
  await page.goto(signInPage)
  expect(await page.evaluate(() => sessionStorage.length + localStorage.length)).toBe(0)
  // An answer that nobody asked for.
  await page.goto(`${signInPage}/sso/acme/corp?code=code-1&state=x`)
  await expect(page.getByRole('alert')).toHaveText(/not begun here/)
})
