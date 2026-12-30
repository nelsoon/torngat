import { spawn } from 'node:child_process'
import { readFileSync } from 'node:fs'

import { expect, test, type Page } from '@playwright/test'

import { plugIn } from '../e2e/played'

const signInPage = 'https://signin.example.com'
const consolePage = 'https://console.example.com'

const press = (page: Page, name: string) => page.getByRole('button', { name, exact: true }).click()
const heading = (page: Page) => page.getByRole('heading', { level: 1 })
const trouble = (page: Page) => page.getByRole('alert')

async function openEmergency(page: Page) {
  await page.goto('about:blank')
  await page.goto(`${signInPage}/#acme`)
  await press(page, 'Use the emergency account')
}

/** The next request of this act is sent twice, as a browser may, and the page has the second answer. */
async function sendTwice(page: Page, act: string) {
  await page.evaluate((act) => {
    const send = window.fetch
    window.fetch = async (...asked) => {
      if (!String(asked[0]).endsWith(act)) return send(...asked)
      window.fetch = send
      const first = await send(...asked)
      if (!first.ok) throw new Error(`the first was answered ${first.status}`)
      return send(...asked)
    }
  }, act)
}

test('the emergency account: its first passkey by the code, a second one, in and out', async ({
  page,
}) => {
  test.setTimeout(120_000)
  const first = await plugIn(page)
  await page.goto(`${signInPage}/#acme`)
  await press(page, 'I have a code for the emergency account')
  await page.getByLabel('Code').fill(readFileSync(process.env.CODE_FILE!, 'utf8').trim())
  await page.getByLabel('Name of the new passkey').fill('safe in the office')
  await press(page, 'Make the passkey')
  await expect(heading(page)).toHaveText('Show the new passkey once')
  // The last step is carried out and its answer is lost: what the page says is right.
  await sendTwice(page, ':confirmEnrolment')
  await press(page, 'Show the new passkey')
  await expect(trouble(page)).toHaveText(/^This code does not work.*it may be ready all the same/)

  await openEmergency(page)
  await sendTwice(page, ':signIn')
  await press(page, 'Sign in with the passkey')
  await expect(trouble(page)).toHaveText(/did not open.*Try once more/)
  await press(page, 'Sign in with the passkey')
  await expect(page).toHaveURL(`${consolePage}/orgs/acme`)
  await expect(page.getByText('the emergency account')).toBeVisible()

  await openEmergency(page)
  await press(page, 'Add another passkey')
  await page.getByLabel('Name of the new passkey').fill('at home')
  await press(page, 'Show a passkey the account has')
  await expect(heading(page)).toHaveText('Now the new one')
  await first.takeAway()
  const second = await plugIn(page)
  await press(page, 'Make the passkey')
  await press(page, 'Show the new passkey')
  await expect(heading(page)).toHaveText('The passkey is ready')
  await press(page, 'Sign in now')
  await press(page, 'Sign in with the passkey')
  await expect(page).toHaveURL(`${consolePage}/orgs/acme`)
  expect(await second.passkeys()).toHaveLength(1)

  // A page loaded again is still signed in, by the cookie alone, which it cannot read.
  await page.reload()
  await expect(page.getByText('the emergency account')).toBeVisible()
  expect(await page.evaluate(() => document.cookie)).toBe('')
  const cookies = await page.context().cookies('https://api.example.com:8446')
  expect(cookies.map(({ name, httpOnly, secure }) => ({ name, httpOnly, secure }))).toEqual([
    { name: '__Host-torngat-session-acme', httpOnly: true, secure: true },
  ])
  await press(page, 'Sign out')
  await expect(heading(page)).toHaveText('You are signed out of acme')
  await page.goto(`${consolePage}/orgs/acme`)
  await expect(heading(page)).toHaveText('You are not signed in to acme')

  // The command: it opens no browser here, and says where to go. Its session is for the script's next steps.
  const args = ['login', '--emergency', '--organization', 'acme', '--sign-in', signInPage]
  const command = spawn(process.env.TORNGAT!, [...args, '--no-browser'], {
    env: {
      ...process.env,
      HOME: process.env.COMMAND_HOME,
      TORNGAT_API: process.env.COMMAND_API,
    },
  })
  let said = ''
  for (const stream of [command.stdout, command.stderr]) stream.on('data', (part) => (said += part))
  const ended = new Promise((over) => command.on('close', over))
  const address = /https:\/\/signin\.example\.com\/#acme\/program\/\d+\/\S{43}\n/
  await expect.poll(() => said).toMatch(address)
  await page.goto('about:blank')
  await page.goto(address.exec(said)![0].trim())
  await expect(heading(page)).toHaveText('Let the torngat command into acme?')
  await press(page, 'Let it in with the passkey')
  await expect(page.getByText('Go back to the terminal')).toBeVisible()
  expect(page.url()).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/$/)
  const signedIn = 'signed in to acme as its emergency account, session acme-emergency'
  await expect.poll(() => said).toContain(signedIn)
  expect(await ended).toBe(0)
})
