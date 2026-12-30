import { spawn } from 'node:child_process'
import { readFileSync } from 'node:fs'

import { expect, test } from '@playwright/test'

import { plugIn } from '../e2e/played'

const signInPage = 'https://signin.example.com'

// As sign-in.spec.ts does it for the first organization, where each step is looked at.
test('the emergency account of a second organization, for the command', async ({ page }) => {
  test.setTimeout(60_000)
  const press = (name: string) => page.getByRole('button', { name, exact: true }).click()
  await plugIn(page)
  await page.goto(`${signInPage}/#partner`)
  await press('I have a code for the emergency account')
  await page.getByLabel('Code').fill(readFileSync(process.env.CODE_FILE!, 'utf8').trim())
  await page.getByLabel('Name of the new passkey').fill('safe')
  await press('Make the passkey')
  await press('Show the new passkey')
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('The passkey is ready')

  const args = ['login', '--emergency', '--organization', 'partner', '--sign-in', signInPage]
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
  const address = /https:\/\/signin\.example\.com\/#partner\/program\/\d+\/\S{43}\n/
  await expect.poll(() => said).toMatch(address)
  await page.goto('about:blank')
  await page.goto(address.exec(said)![0].trim())
  await press('Let it in with the passkey')
  await expect.poll(() => said).toContain('session partner-emergency')
  expect(await ended).toBe(0)
})
