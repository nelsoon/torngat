import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'

import AxeBuilder from '@axe-core/playwright'
import { expect, test as base, type Page } from '@playwright/test'

import {
  Api,
  busy,
  challenge,
  code,
  consolePage,
  enrolment,
  failure,
  hash,
  over,
  plugIn,
  programCode,
  refused,
  signInPage,
  usual,
} from './played'

/** Every test ends with what no page may do. */
const test = base.extend<{ api: Api }>({
  api: [
    async ({ page }, use) => {
      const api = new Api()
      await api.play(page)
      await use(api)
      expect(api.wrong).toEqual([])
      const secret = code.split('.')[2]!
      expect(page.url()).not.toContain(secret)
      expect(api.console.join('\n')).not.toContain(secret)
      // The session's cookie is the API's, and not to be read here.
      const stored = await page.evaluate(() => [
        document.cookie,
        localStorage.length,
        sessionStorage.length,
      ])
      expect(stored).toEqual(['', 0, 0])
      // Nor has a page left anything when it left for another site.
      expect(await page.context().storageState()).toEqual({ cookies: [], origins: [] })
    },
    { auto: true },
  ],
})

const press = (page: Page, name: string) => page.getByRole('button', { name, exact: true }).click()
const heading = (page: Page) => page.getByRole('heading', { level: 1 })
const trouble = (page: Page) => page.getByRole('alert')
const nameField = (page: Page) => page.getByLabel('Name of the new passkey')

/** Has the API answer for a local user what it answers for the emergency account. */
function forUsers(api: Api) {
  const answers = Object.entries(usual).filter(([act]) => act.includes(' emergency:'))
  for (const [act, answer] of answers) {
    api.answers[`${act}${act.includes('?') ? '&' : '?'}account=user`] = answer
  }
}

async function openEmergency(page: Page) {
  // Not only another fragment, which would not load the page again.
  await page.goto('about:blank')
  await page.goto(`${signInPage}/#acme`)
  await press(page, 'Use the emergency account')
  await expect(heading(page)).toHaveText('Emergency account of acme')
}
async function openCode(page: Page) {
  await page.goto('about:blank')
  await page.goto(`${signInPage}/#acme`)
  await press(page, 'I have a code for the emergency account')
  await page.getByLabel('Code').fill(code)
  await nameField(page).fill('safe in the office')
}
async function makeByCode(page: Page) {
  await openCode(page)
  await press(page, 'Make the passkey')
  await expect(heading(page)).toHaveText('Show the new passkey once')
}

test('a code makes the passkey, and the passkey signs in', async ({ page, api }) => {
  const key = await plugIn(page)
  await makeByCode(page)
  expect(await key.passkeys()).toMatchObject([
    { isResidentCredential: true, rpId: 'signin.localhost' },
  ])
  await press(page, 'Show the new passkey')
  await expect(heading(page)).toHaveText('The passkey is ready')
  await expect(page.getByText('"safe in the office" now opens')).toBeVisible()
  expect(api.body('POST emergency:beginEnrolment')).toEqual({ code })
  expect(api.body('POST emergency:enrol')).toMatchObject({ code, sealed: 'sealed-2' })
  expect(api.body('POST emergency:confirmEnrolment')).toMatchObject({
    code,
    name: 'safe in the office',
    answer: { sealed: 'sealed-3', user_handle: enrolment.user_id },
  })

  await press(page, 'Sign in now')
  await press(page, 'Sign in with the passkey')
  await expect(page).toHaveURL(`${consolePage}/orgs/acme`)
  const { client_data_json, user_handle } = api.body('POST emergency:signIn')!
  expect(user_handle).toBe(enrolment.user_id)
  expect(JSON.parse(Buffer.from(String(client_data_json), 'base64url').toString())).toMatchObject({
    type: 'webauthn.get',
    challenge: challenge.challenge,
    origin: signInPage,
  })
  await expect(heading(page)).toHaveText('acme')
  await expect(page.getByText('the emergency account')).toBeVisible()
  await expect(page.getByText('So far this account can only sign in')).toBeVisible()
})

test('a local user makes a passkey with their name and code, and signs in', async ({
  page,
  api,
}) => {
  forUsers(api)
  await plugIn(page)
  await page.goto(`${signInPage}/#acme`)
  await press(page, 'Sign in with a passkey')
  await expect(heading(page)).toHaveText('Sign in to acme with a passkey')
  await press(page, 'I have a code')
  await page.getByLabel('User name').fill('Marie')
  await page.getByLabel('Code').fill(code)
  await nameField(page).fill('phone')
  await press(page, 'Make the passkey')
  await expect(page.getByLabel('User name')).toBeFocused()
  expect(api.acts()).toEqual([])
  await page.getByLabel('User name').fill(' marie ')
  await press(page, 'Make the passkey')
  await press(page, 'Show the new passkey')
  await expect(page.getByText('"phone" now signs you in to acme.')).toBeVisible()
  const made = ['beginEnrolment', 'enrol', 'confirmEnrolment'].map((act) => `${act}?account=user`)
  expect(api.acts()).toEqual(made)
  const withName = { code, user: 'marie' }
  for (const act of made) expect(api.body(`POST emergency:${act}`)).toMatchObject(withName)

  // One more passkey is asked for by one that they have: neither a name nor a code goes with it.
  await press(page, 'Sign in now')
  api.asked.length = 0
  api.answers['POST emergency:beginEnrolment?account=user'] = refused
  await press(page, 'Add another passkey')
  await nameField(page).fill('at home')
  await press(page, 'Show a passkey the account has')
  await expect(trouble(page)).toHaveText(/This passkey did not sign you in to acme/)
  expect(api.acts()).toEqual(['challenge?purpose=enrolment&account=user', made[0]])
  expect(Object.keys(api.body(`POST emergency:${made[0]}`)!)).toEqual(['answer'])

  await press(page, 'Back')
  await press(page, 'Sign in with the passkey')
  await expect(page).toHaveURL(`${consolePage}/orgs/acme`)
  expect(api.acts()).toContain('signIn?account=user')
})

test('a code of a local user that is refused says what to look at', async ({ page, api }) => {
  api.answers['POST emergency:beginEnrolment?account=user'] = refused
  await plugIn(page)
  await page.goto(`${signInPage}/#acme`)
  await press(page, 'Sign in with a passkey')
  await press(page, 'I have a code')
  await page.getByLabel('User name').fill('marie')
  await page.getByLabel('Code').fill(code)
  await nameField(page).fill('phone')
  await press(page, 'Make the passkey')
  await expect(trouble(page)).toHaveText(/Check the organization and your user name/)
  expect(api.acts()).toEqual(['beginEnrolment?account=user'])
})

test('who turns back from the user sign-in is the emergency account after all', async ({
  page,
  api,
}) => {
  await plugIn(page)
  await makeByCode(page)
  await press(page, 'Show the new passkey')
  await expect(heading(page)).toHaveText('The passkey is ready')
  await page.goto('about:blank')
  await page.goto(`${signInPage}/#acme`)
  await press(page, 'Sign in with a passkey')
  await expect(heading(page)).toHaveText('Sign in to acme with a passkey')
  await press(page, 'Back')
  await press(page, 'Use the emergency account')
  await expect(heading(page)).toHaveText('Emergency account of acme')
  api.asked.length = 0
  await press(page, 'Sign in with the passkey')
  await expect(page).toHaveURL(`${consolePage}/orgs/acme`)
  expect(api.acts()).toContain('signIn')
  expect(api.acts().filter((act) => act.includes('account='))).toEqual([])
})

test('a passkey adds another one, on another device', async ({ page, api }) => {
  const old = await plugIn(page)
  await makeByCode(page)
  const [first] = await old.passkeys()
  const held = Buffer.from(first!.credentialId, 'base64').toString('base64url')
  api.answers['POST emergency:beginEnrolment'] = {
    body: { ...enrolment, exclude_credentials: [held] },
  }
  await openEmergency(page)
  await press(page, 'Add another passkey')
  await nameField(page).fill('at home')
  api.asked.length = 0
  await press(page, 'Show a passkey the account has')
  await expect(heading(page)).toHaveText('Now the new one')

  await press(page, 'Make the passkey')
  await expect(trouble(page)).toHaveText(/This device has a passkey of the account already/)
  await old.takeAway()
  const fresh = await plugIn(page)
  await press(page, 'Make the passkey')
  await expect(heading(page)).toHaveText('Show the new passkey once')
  expect(await fresh.passkeys()).toHaveLength(1)
  await press(page, 'Show the new passkey')
  await expect(heading(page)).toHaveText('The passkey is ready')
  expect(api.acts()).toEqual([
    'challenge?purpose=enrolment',
    'beginEnrolment',
    'enrol',
    'confirmEnrolment',
  ])
  expect(api.body('POST emergency:beginEnrolment')).toHaveProperty('answer.credential_id', held)
  expect(api.body('POST emergency:enrol')).not.toHaveProperty('code')
  expect(api.body('POST emergency:confirmEnrolment')).not.toHaveProperty('code')
})

/** A program on this computer that waits for a code: what was sent to it. */
async function listens(api: Api) {
  const got: Record<'method' | 'url' | 'type' | 'body', string | undefined>[] = []
  const server = createServer((request, response) => {
    let body = ''
    request.on('data', (part) => (body += part))
    request.on('end', () => {
      const { method, url, headers } = request
      if (url === '/') got.push({ method, url, type: headers['content-type'], body })
      response.end('<!doctype html><title>x</title>Go back')
    })
  })
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  api.sites.push(`http://127.0.0.1:${port}`)
  return { port, got, end: () => server.close() }
}

test('a program is let in by a form that this computer alone gets', async ({ page, api }) => {
  await plugIn(page)
  await makeByCode(page)
  await press(page, 'Show the new passkey')
  await expect(heading(page)).toHaveText('The passkey is ready')
  const program = await listens(api)
  api.asked.length = 0
  const addresses: string[] = []
  page.on('request', (request) => addresses.push(request.url()))
  await page.goto('about:blank')
  await page.goto(`${signInPage}/#acme/program/${program.port}/${hash}`)
  await expect(heading(page)).toHaveText('Let the torngat command into acme?')
  await expect(page.getByRole('main')).toContainText(
    'The torngat command on this computer gets full control of acme for one hour. It signs in as the emergency account.',
  )
  await expect(page.getByRole('main')).toContainText(
    'Close this page if you did not just type torngat login --emergency.',
  )
  // Nothing else can be done here.
  await expect(page.getByRole('main').getByRole('button')).toHaveText([
    'Let it in with the passkey',
  ])
  expect(api.acts()).toEqual([])
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([])

  api.answers['POST emergency:signInProgram'] = [
    refused,
    { body: { code: programCode, expires_in: 60 } },
  ]
  await press(page, 'Let it in with the passkey')
  await expect(trouble(page)).toHaveText(/did not open the emergency account of acme/)
  expect(program.got).toEqual([])
  await press(page, 'Let it in with the passkey')
  await expect(page).toHaveURL(`http://127.0.0.1:${program.port}/`)
  const type = 'application/x-www-form-urlencoded'
  expect(program.got).toEqual([{ method: 'POST', url: '/', type, body: `code=${programCode}` }])
  expect(api.acts().slice(-2)).toEqual([
    `challenge?purpose=program&program=${hash}`,
    'signInProgram',
  ])
  // The code is in no address.
  expect(addresses.join('\n')).not.toContain(programCode)
  program.end()
})

test('a program is let in as a local user, and the page says so first', async ({ page, api }) => {
  forUsers(api)
  await plugIn(page)
  await makeByCode(page)
  await press(page, 'Show the new passkey')
  await expect(heading(page)).toHaveText('The passkey is ready')
  const program = await listens(api)
  api.asked.length = 0
  await page.goto('about:blank')
  await page.goto(`${signInPage}/#acme/program/${program.port}/${hash}/user`)
  await expect(heading(page)).toHaveText('Let the torngat command into acme?')
  const main = page.getByRole('main')
  await expect(main).toContainText(
    'The torngat command on this computer signs in to acme as you, a local user, and can do there what you can.',
  )
  await expect(main).toContainText('Close this page if you did not just type torngat login --user.')
  await expect(main).not.toContainText('emergency')
  await expect(main.getByRole('button')).toHaveText(['Let it in with the passkey'])
  expect(api.acts()).toEqual([])

  const act = 'signInProgram?account=user'
  const given = { body: { code: programCode, expires_in: 60 } }
  api.answers[`POST emergency:${act}`] = [refused, given]
  await press(page, 'Let it in with the passkey')
  await expect(trouble(page)).toHaveText(/This passkey did not sign you in to acme/)
  expect(program.got).toEqual([])
  await press(page, 'Let it in with the passkey')
  await expect(page).toHaveURL(`http://127.0.0.1:${program.port}/`)
  const type = 'application/x-www-form-urlencoded'
  expect(program.got).toEqual([{ method: 'POST', url: '/', type, body: `code=${programCode}` }])
  const asked = `challenge?purpose=program&program=${hash}&account=user`
  expect(api.acts()).toEqual([asked, act, asked, act])
  program.end()
})

test('the page takes three parts or none', async ({ page, api }) => {
  await page.addInitScript(() => {
    if (navigator.credentials) navigator.credentials.get = () => Promise.reject(new Error('asked'))
  })
  for (const wrong of [
    'acme/program',
    'acme/program/4000',
    `acme/program/80/${hash}`,
    `acme/program/65536/${hash}`,
    `acme/program/04000/${hash}`,
    `acme/program/4000/${hash}x`,
    `acme/program/4000/${hash}/more`,
    `acme/program/4000/${hash}/`,
    `acme/program/4000/${hash}/User`,
    `acme/program/4000/${hash}/users`,
    `acme/program/4000/${hash}/emergency`,
    `acme/program/4000/${hash}/user/`,
    `acme/program/4000/${hash}/user/more`,
    `acme/program/4000/user/${hash}`,
    `acme/program/80/${hash}/user`,
    `acme/program/4000/${hash}x/user`,
    `acme/program/4000@example.com/${hash}`,
    `acme/other/4000/${hash}`,
    `Acme/program/4000/${hash}`,
    `/program/4000/${hash}`,
  ]) {
    await page.goto('about:blank')
    await page.goto(`${signInPage}/#${wrong}`)
    await expect(heading(page), wrong).toHaveText('Sign in')
    await expect(page.getByLabel('Organization'), wrong).toHaveValue('')
  }
  // Another address in the same page shows what that one is for.
  await page.evaluate((to) => (location.hash = to), `acme/program/4000/${hash}`)
  await expect(heading(page)).toHaveText('Let the torngat command into acme?')
  await page.evaluate((to) => (location.hash = to), `beta/program/4000/${hash}`)
  await expect(heading(page)).toHaveText('Let the torngat command into beta?')
  await expect(page.getByRole('main')).toContainText('It signs in as the emergency account.')
  await page.evaluate((to) => (location.hash = to), `beta/program/4000/${hash}/user`)
  await expect(page.getByRole('main')).toContainText('as you, a local user')
  await page.evaluate(() => (location.hash = 'acme'))
  await expect(page.getByLabel('Organization')).toHaveValue('acme')
  expect(api.acts()).toEqual([])
})

test('nothing is asked of the API or of a device before a press', async ({ page, api }) => {
  await page.addInitScript(() => {
    const asked = () => {
      throw new Error('a device was asked')
    }
    // Not on about:blank.
    if (!navigator.credentials) return
    navigator.credentials.get = asked
    navigator.credentials.create = asked
  })
  await openEmergency(page)
  await press(page, 'Add another passkey')
  await openCode(page)
  expect(api.acts()).toEqual([])
})

for (const [title, answer, words] of [
  ['refused', refused, 'This passkey did not open the emergency account of acme. Try once more.'],
  ['busy, with a time', busy, 'The platform is busy.'],
  ['the challenge is over', over, 'That took too long'],
  ['too many tries', failure(429, 'RESOURCE_EXHAUSTED'), 'Wait a minute'],
  ['no answer', 'nothing', 'The platform cannot be reached.'],
  ['unclear', failure(503, 'UNAVAILABLE'), 'The platform is busy.'],
  ['a fault', failure(500, 'INTERNAL'), 'Something went wrong.'],
  ['not an answer of the API', { status: 502, body: {} }, 'Something went wrong.'],
] as const) {
  test(`a sign-in that fails says what to do: ${title}`, async ({ page, api }) => {
    await plugIn(page)
    await makeByCode(page)
    api.answers['POST emergency:signIn'] = [answer, { status: 201, body: {} }]
    await openEmergency(page)
    await press(page, 'Sign in with the passkey')
    await expect(trouble(page)).toContainText(words)
    await expect(trouble(page)).toBeFocused()
    await expect(page.getByText('A text that no page shows.')).toHaveCount(0)
    // Its answer was sent once: a second try has a challenge of its own.
    expect(api.acts().filter((act) => act === 'signIn')).toHaveLength(1)
    await press(page, 'Sign in with the passkey')
    await expect(page).toHaveURL(`${consolePage}/orgs/acme`)
    // What the organization's page asks may have come by now, or not yet.
    const later = ['GET whoami', 'GET sessions/current']
    const made = ['beginEnrolment', 'enrol']
    const twice = ['challenge', 'signIn', 'challenge', 'signIn']
    expect(api.acts().filter((act) => !later.includes(act))).toEqual([...made, ...twice])
  })
}

test('a busy platform is asked again by itself, three times', async ({ page, api }) => {
  api.answers['POST emergency:challenge'] = busy
  await openEmergency(page)
  // The second press does nothing: one request at a time.
  await page.getByRole('button', { name: 'Sign in with the passkey' }).dblclick()
  await expect(page.getByRole('status')).toHaveText(/trying again in 1 s/)
  await expect(trouble(page)).toHaveText(/The platform is busy/)
  expect(api.acts()).toEqual(['challenge', 'challenge', 'challenge', 'challenge'])
})

test('a long wait is told and not waited for', async ({ page, api }) => {
  api.answers['POST emergency:challenge'] = failure(503, 'UNAVAILABLE', {}, { 'retry-after': '30' })
  await openEmergency(page)
  await press(page, 'Sign in with the passkey')
  await expect(trouble(page)).toHaveText(/The platform is busy/)
  expect(api.acts()).toEqual(['challenge'])
})

test('a touch that does not come ends nothing', async ({ page, api }) => {
  const key = await plugIn(page, { isTouched: false })
  await openCode(page)
  await press(page, 'Make the passkey')
  await expect(trouble(page)).toHaveText(/Nothing happened yet/)
  await key.setTouched(true)
  await press(page, 'Make the passkey')
  await expect(heading(page)).toHaveText('Show the new passkey once')
  await key.setTouched(false)
  await press(page, 'Show the new passkey')
  await expect(trouble(page)).toHaveText(/Nothing happened yet/)
  await key.setTouched(true)
  await press(page, 'Show the new passkey')
  await expect(heading(page)).toHaveText('The passkey is ready')
  expect(api.acts().filter((act) => act === 'confirmEnrolment')).toHaveLength(1)
})

test('who leaves a step ends what it asked for', async ({ page, api }) => {
  const key = await plugIn(page)
  await key.takeAway()
  await openEmergency(page)
  await press(page, 'Sign in with the passkey')
  await expect(page.getByRole('status')).toHaveText(/it asks for the passkey/)
  await press(page, 'Back')
  await expect(heading(page)).toHaveText('Sign in')
  await expect(heading(page)).toBeFocused()
  await press(page, 'Use the emergency account')
  await expect(page.getByRole('status')).toHaveText('')
  await expect(trouble(page)).toHaveCount(0)
  expect(api.acts()).toEqual(['challenge'])
})

test('a key without a PIN is told to need one', async ({ page }) => {
  await plugIn(page, { hasPin: false })
  await openCode(page)
  await press(page, 'Make the passkey')
  await expect(trouble(page)).toContainText('PIN')
})

test('a browser without passkeys', async ({ page }) => {
  await page.addInitScript(() => Reflect.deleteProperty(window, 'PublicKeyCredential'))
  await openCode(page)
  await press(page, 'Make the passkey')
  await expect(trouble(page)).toHaveText(/This browser cannot use a passkey/)
})

for (const [title, act, answer, words] of [
  ['a code that is over', 'beginEnrolment', refused, 'This code does not work, or no longer.'],
  ['a change beside it', 'beginEnrolment', over, 'Something changed meanwhile. Begin again.'],
  ['an organization in use', 'beginEnrolment', failure(409, 'ALREADY_EXISTS'), 'is in use already'],
  [
    'a frozen organization',
    'beginEnrolment',
    failure(403, 'PERMISSION_DENIED', { details: [{ reason: 'FROZEN' }] }),
    'acme is frozen by the platform.',
  ],
  ['a device that is not accepted', 'enrol', over, 'the device was not accepted'],
  ['no place for it now', 'enrol', busy, 'The platform is busy.'],
  ['a last step too late', 'confirmEnrolment', over, 'That took too long, that name is taken'],
  ['a last step refused', 'confirmEnrolment', refused, 'This code does not work, or no longer.'],
  ['no place for the last step', 'confirmEnrolment', busy, 'The platform is busy.'],
  [
    'a name that the API does not take',
    'confirmEnrolment',
    failure(400, 'INVALID_ARGUMENT'),
    'The platform did not take what was sent.',
  ],
] as const) {
  test(`${title}: the form is there, as it was`, async ({ page, api }) => {
    await plugIn(page)
    api.answers[`POST emergency:${act}`] = answer
    await openCode(page)
    await press(page, 'Make the passkey')
    if (act === 'confirmEnrolment') await press(page, 'Show the new passkey')
    await expect(trouble(page)).toContainText(words)
    const may = trouble(page).getByText('it may be ready all the same')
    const isUnclear = act === 'confirmEnrolment' && !title.startsWith('a name')
    await expect(may).toHaveCount(isUnclear ? 1 : 0)
    expect(api.acts().filter((one) => one === act)).toHaveLength(1)
    await expect(heading(page)).toHaveText('Make a passkey for acme')
    await expect(page.getByLabel('Code')).toHaveValue(code)
    await expect(nameField(page)).toHaveValue('safe in the office')
  })
}

test('a last step without an answer may have been done, and it is said', async ({ page, api }) => {
  await plugIn(page)
  await makeByCode(page)
  api.answers['POST emergency:confirmEnrolment'] = 'nothing'
  api.answers['POST emergency:beginEnrolment'] = refused
  await press(page, 'Show the new passkey')
  await expect(trouble(page)).toHaveText(/cannot be reached.*it may be ready all the same/)
  // It was: the code is used.
  await press(page, 'Make the passkey')
  await expect(trouble(page)).toHaveText(/This code does not work.*it may be ready all the same/)
})

test('another passkey than the new one is not sent', async ({ page, api }) => {
  const old = await plugIn(page)
  await makeByCode(page)
  await press(page, 'Show the new passkey')
  await expect(heading(page)).toHaveText('The passkey is ready')
  const isLast = () => api.acts().filter((act) => act === 'confirmEnrolment').length
  await openEmergency(page)
  await press(page, 'Add another passkey')
  await nameField(page).fill('at home')
  await press(page, 'Show a passkey the account has')
  await expect(heading(page)).toHaveText('Now the new one')
  const held = await old.passkeys()
  await old.takeAway()
  const fresh = await plugIn(page)
  await press(page, 'Make the passkey')
  await expect(heading(page)).toHaveText('Show the new passkey once')
  await fresh.takeAway()
  const again = await plugIn(page)
  await again.put(held[0]!)
  await press(page, 'Show the new passkey')
  await expect(trouble(page)).toHaveText(
    'That was another passkey. Show the one that you just made.',
  )
  await expect(heading(page)).toHaveText('Show the new passkey once')
  expect(isLast()).toBe(1)
})

for (const act of ['challenge', 'beginEnrolment'] as const) {
  test(`a device is waited for as long as the challenge of ${act} lasts`, async ({ page, api }) => {
    const key = await plugIn(page)
    await key.takeAway()
    const body = act === 'challenge' ? challenge : enrolment
    api.answers[`POST emergency:${act}`] = { body: { ...body, expires_in: 2 } }
    await (act === 'challenge' ? openEmergency(page) : openCode(page))
    await press(page, act === 'challenge' ? 'Sign in with the passkey' : 'Make the passkey')
    await expect(page.getByRole('status')).toHaveText(/it asks for the passkey/)
    await expect(trouble(page)).toHaveText(/That took too long/)
  })
}

test('a challenge that is over is not shown to a device', async ({ page, api }) => {
  await plugIn(page)
  api.answers['POST emergency:enrol'] = { body: { ...challenge, expires_in: 1 } }
  await makeByCode(page)
  await page.waitForTimeout(1_100)
  await press(page, 'Show the new passkey')
  await expect(trouble(page)).toHaveText(/That took too long/)
  await expect(trouble(page)).not.toContainText('it may be ready all the same')
  await expect(heading(page)).toHaveText('Make a passkey for acme')
  expect(api.acts()).not.toContain('confirmEnrolment')
})

test('an API that never answers is given up', async ({ page, api }) => {
  api.answers['POST emergency:challenge'] = 'silence'
  await openEmergency(page)
  await press(page, 'Sign in with the passkey')
  await expect(page.getByRole('status')).toHaveText('Asking the platform…')
  await expect(trouble(page)).toHaveText(/cannot be reached/, { timeout: 20_000 })
})

test('a page that was left has no code any more', async ({ page }) => {
  await openCode(page)
  await page.evaluate(() => window.dispatchEvent(new Event('pagehide')))
  await expect(page.getByLabel('Code')).toHaveValue('')
  await expect(nameField(page)).toHaveValue('safe in the office')
})

test('another address fills in its organization, but not while a step is under way', async ({
  page,
}) => {
  const go = (org: string) => page.evaluate((org) => (location.hash = org), org)
  await page.goto(`${signInPage}/#acme`)
  await go('beta')
  await expect(page.getByLabel('Organization')).toHaveValue('beta')
  await press(page, 'Use the emergency account')
  await go('gamma')
  await expect(heading(page)).toHaveText('Emergency account of beta')
})

test('a full account is said when a passkey is added', async ({ page, api }) => {
  await plugIn(page)
  await makeByCode(page)
  api.answers['POST emergency:beginEnrolment'] = over
  await openEmergency(page)
  await press(page, 'Add another passkey')
  await nameField(page).fill('at home')
  await press(page, 'Show a passkey the account has')
  await expect(trouble(page)).toHaveText(/four passkeys already/)
})

test('what cannot be right is not sent', async ({ page, api }) => {
  await page.goto(`${signInPage}/#Not%20a%20name`)
  await expect(page.getByLabel('Organization')).toHaveValue('')
  await page.getByLabel('Organization').fill('../acme')
  await press(page, 'I have a code for the emergency account')
  await expect(page.getByLabel('Organization')).toBeFocused()
  await press(page, 'Use the emergency account')
  await expect(page.getByText('Small letters, digits and dashes')).toBeVisible()
  await page.getByLabel('Organization').fill(' acme ')
  await press(page, 'I have a code for the emergency account')
  await page.getByLabel('Code').fill(code.slice(0, -1))
  await press(page, 'Make the passkey')
  await expect(page.getByLabel('Code')).toBeFocused()
  await expect(page.getByLabel('Code')).toHaveAccessibleDescription(/not a whole code/)
  await expect(nameField(page)).toHaveAccessibleDescription(/1 to 64/)
  await page.getByLabel('Code').fill(code)
  for (const name of ['a\u200Db', 'a\u00ADb', 'a'.repeat(65)]) {
    await nameField(page).fill(name)
    await press(page, 'Make the passkey')
    await expect(nameField(page)).toBeFocused()
  }
  expect(api.acts()).toEqual([])
})

test('the whole way by the keyboard alone', async ({ page }) => {
  await plugIn(page)
  const enter = async (label: string) => {
    for (let tabs = 0; tabs < 12; tabs++) {
      const at = await page.evaluate(() => document.activeElement?.textContent)
      if (at === label) return page.keyboard.press('Enter')
      await page.keyboard.press('Tab')
    }
    throw new Error(`${label} is not reached by Tab`)
  }
  await page.goto(signInPage)
  await expect(page.getByLabel('Organization')).toBeVisible()
  await page.keyboard.press('Tab')
  await page.keyboard.type('acme')
  await enter('Use the emergency account')
  await expect(heading(page)).toHaveText('Emergency account of acme')
  await enter('Back')
  await enter('I have a code for the emergency account')
  await expect(heading(page)).toBeFocused()
  await page.keyboard.press('Tab')
  await page.keyboard.type(code)
  await page.keyboard.press('Tab')
  await page.keyboard.type('safe in the office')
  await page.keyboard.press('Enter')
  await expect(heading(page)).toHaveText('Show the new passkey once')
  await expect(heading(page)).toBeFocused()
  await enter('Show the new passkey')
  await expect(heading(page)).toHaveText('The passkey is ready')
  await enter('Sign in now')
  await expect(heading(page)).toBeFocused()
  await enter('Sign in with the passkey')
  await expect(page).toHaveURL(`${consolePage}/orgs/acme`)
  await expect(heading(page)).toHaveText('acme')
  await enter('Sign out')
  await expect(heading(page)).toHaveText('You are signed out of acme')
  await enter('Sign in')
  await expect(page).toHaveURL(`${signInPage}/#acme`)
  await expect(page.getByLabel('Organization')).toHaveValue('acme')
})

test.describe('the application', () => {
  const open = (page: Page) => page.goto(`${consolePage}/orgs/acme`)

  test('it asks for the organization and shows a person of a provider', async ({ page, api }) => {
    api.answers['GET whoami'] = { body: { kind: 'user', provider: 'okta', subject: '00u1' } }
    await page.goto(consolePage)
    await page.getByLabel('Organization').fill('acme')
    await page.keyboard.press('Enter')
    await expect(page).toHaveURL(`${consolePage}/orgs/acme`)
    await expect(page.getByText('00u1, of okta')).toBeVisible()
    await expect(page.getByText('use the torngat command.')).toBeVisible()
  })

  test('of a local user it shows no uid', async ({ page, api }) => {
    const user = { kind: 'user', provider: 'local', subject: '0193b2a4' }
    api.answers['GET whoami'] = { body: user }
    await open(page)
    await expect(page.getByText('a local user')).toBeVisible()
    const command = page.getByText('Nothing can be changed here yet: use the torngat command.', {
      exact: true,
    })
    await expect(command).toBeVisible()
    await expect(page.getByText('0193b2a4')).toHaveCount(0)
    api.answers['GET whoami'] = { body: { ...user, user_name: 'marie' } }
    await page.reload()
    await expect(page.getByText('marie', { exact: true })).toBeVisible()
    await expect(command).toBeVisible()
    await expect(page.getByText('0193b2a4')).toHaveCount(0)
  })

  test('nobody signed in: the way to sign in', async ({ page, api }) => {
    api.answers['GET whoami'] = refused
    await open(page)
    await expect(heading(page)).toHaveText('You are not signed in to acme')
    const link = page.getByRole('link', { name: 'Sign in' })
    await expect(link).toHaveAttribute('href', `${signInPage}/#acme`)
  })

  test('the end of the session is said before and after', async ({ page, api }) => {
    api.answers['GET sessions/current'] = { body: { expires_in: 302 } }
    await page.clock.install()
    await open(page)
    await expect(heading(page)).toHaveText('acme')
    await expect(page.getByRole('status')).toHaveText('')
    await page.clock.runFor(3_000)
    await expect(page.getByRole('status')).toHaveText(/ends in 5 minutes/)
    await page.clock.runFor(250_000)
    await expect(page.getByRole('status')).toHaveText(/ends in a minute/)
    await page.clock.runFor(60_000)
    await expect(heading(page)).toHaveText('Your session at acme is over')
    await expect(heading(page)).toBeFocused()
  })

  test('a platform that is silent is given up', async ({ page, api }) => {
    api.answers['GET whoami'] = 'silence'
    await open(page)
    await expect(trouble(page)).toHaveText(/cannot be reached/, { timeout: 20_000 })
  })

  test('a platform that does not answer is asked again', async ({ page, api }) => {
    api.answers['GET whoami'] = ['nothing', refused]
    await open(page)
    await expect(heading(page)).toHaveText('acme cannot be shown now')
    await press(page, 'Try again')
    await expect(heading(page)).toHaveText('You are not signed in to acme')
  })

  test('a sign-out that did not happen is said', async ({ page, api }) => {
    api.answers['DELETE sessions/current'] = ['nothing', refused]
    await open(page)
    await press(page, 'Sign out')
    await expect(trouble(page)).toHaveText(/You may still be signed in/)
    // The session is over already: signed out all the same.
    await press(page, 'Sign out')
    await expect(heading(page)).toHaveText('You are signed out of acme')
  })

  test('a path that is no organization asks nothing', async ({ page, api }) => {
    await page.goto(`${consolePage}/orgs/..%2Fwhoami`)
    await expect(heading(page)).toHaveText('There is no such page')
    expect(api.acts()).toEqual([])
  })
})

for (const colorScheme of ['light', 'dark'] as const) {
  test(`no step has an accessibility violation, ${colorScheme}`, async ({ page, api }) => {
    // The narrowest that a page has to do with (WCAG 1.4.10).
    if (colorScheme === 'dark') await page.setViewportSize({ width: 320, height: 640 })
    const check = async (title: string) => {
      await expect(heading(page)).toHaveText(title)
      expect((await new AxeBuilder({ page }).analyze()).violations, title).toEqual([])
      const wide = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)
      expect(wide, title).toBeLessThanOrEqual(0)
    }
    await page.emulateMedia({ colorScheme })
    await plugIn(page)
    await page.goto(`${signInPage}/#acme`)
    await check('Sign in')
    await press(page, 'I have a code for the emergency account')
    await press(page, 'Make the passkey')
    await check('Make a passkey for acme')
    await makeByCode(page)
    await check('Show the new passkey once')
    await press(page, 'Show the new passkey')
    await check('The passkey is ready')
    await press(page, 'Sign in now')
    api.answers['POST emergency:signIn'] = refused
    await press(page, 'Sign in with the passkey')
    await expect(trouble(page)).toBeVisible()
    await check('Emergency account of acme')
    await press(page, 'Add another passkey')
    await check('Add a passkey to acme')
    await nameField(page).fill('at home')
    await press(page, 'Show a passkey the account has')
    await check('Now the new one')
    await page.goto('about:blank')
    await page.goto(`${signInPage}/#acme`)
    await press(page, 'Sign in with a passkey')
    await check('Sign in to acme with a passkey')
    await press(page, 'I have a code')
    await press(page, 'Make the passkey')
    await expect(page.getByLabel('User name')).toBeVisible()
    await check('Make a passkey for acme')
    api.answers['GET sessions/current'] = { body: { expires_in: 200 } }
    await page.goto(`${consolePage}/orgs/acme`)
    await check('acme')
    await press(page, 'Sign out')
    await check('You are signed out of acme')
  })
}
