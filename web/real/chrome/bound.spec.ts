import { readFileSync } from 'node:fs'
import { createServer } from 'node:https'
import { expect, test, type BrowserContext, type Page } from '@playwright/test'

const signInPage = 'https://signin.example.com'
const consolePage = 'https://console.example.com'
const api = 'https://api.example.com:8446'
const sibling = 'https://blog.example.com'
const current = `${api}/v1/orgs/acme/sessions/current`
const session = '__Host-torngat-session-acme'
const pass = '__Host-torngat-pass-acme'
const passThere = '__Host-torngat-pass-partner'

const press = (page: Page, name: string) => page.getByRole('button', { name, exact: true }).click()

async function cookie(context: BrowserContext, name: string) {
  return (await context.cookies(api)).find((one) => one.name === name)
}

/** What a page of the console is answered about its own session at `org`. */
function asks(page: Page, org = 'acme') {
  return page.evaluate(
    async (current) => {
      const told = await fetch(current, { credentials: 'include' })
      return { status: told.status, bound: told.ok ? (await told.json()).browser_bound : undefined }
    },
    current.replace('/acme/', `/${org}/`),
  )
}

/** What this Chrome says that it did with the session, in order. */
async function said(page: Page) {
  const events: string[] = []
  const chrome = await page.context().newCDPSession(page)
  // Not in the types: the draft is not final.
  const send = chrome.send.bind(chrome) as (what: string, how?: object) => Promise<unknown>
  const on = chrome.on.bind(chrome) as unknown as (
    what: string,
    then: (told: Record<string, object | undefined>) => void,
  ) => void
  on('Network.deviceBoundSessionEventOccurred', (told) => {
    const { creationEventDetails, refreshEventDetails, terminationEventDetails } = told
    const details = creationEventDetails ?? refreshEventDetails ?? terminationEventDetails
    if (details) events.push(JSON.stringify({ ...details, newSession: undefined }))
  })
  await send('Network.enable')
  await send('Network.enableDeviceBoundSessions', { enable: true })
  return events
}

/** Signs in, and waits until the browser has a pass. */
async function signIn(page: Page, events: string[]) {
  const before = events.length
  await page.goto('about:blank')
  await page.goto(`${signInPage}/#acme`)
  await press(page, 'Sign in with your company account')
  await press(page, 'Go to idp.test')
  await expect(page).toHaveURL(`${consolePage}/orgs/acme`)
  await expect(page.getByText('ann, of corp')).toBeVisible()
  await given(page, pass, events, before)
}

/** Waits until the browser has the pass `name`, by what it says that it did since `before`. */
async function given(page: Page, name: string, events: string[], before: number) {
  for (let tried = 0; tried < 50; tried++) {
    if (await cookie(page.context(), name)) return
    await page.waitForTimeout(200)
  }
  const since = events.slice(before).join(' ')
  throw new Error(
    since
      ? `this Chrome answered the offer of the session, and did not take our answer: ${since}`
      : 'this Chrome never answered the offer of the session: its features changed, or it does not read our offer',
  )
}

test('Chrome binds a session, and a copy of its cookie is refused elsewhere', async ({
  page,
  browser,
}) => {
  test.setTimeout(90_000)
  const context = page.context()
  const events = await said(page)
  await signIn(page, events)
  expect(await asks(page), events.join(' ')).toEqual({ status: 200, bound: true })

  // Another browser with the session's cookie alone.
  const thief = await browser.newContext()
  await thief.addCookies([(await cookie(context, session))!])
  const theirs = await thief.newPage()
  await theirs.goto(consolePage)
  expect((await asks(theirs)).status).toBe(503)
  await thief.close()

  // A pass that is over: Chrome asks for the next one, and the page notices nothing. Twice, as it goes on with
  // the instructions of its last answer.
  for (let time = 0; time < 2; time++) {
    await context.clearCookies({ name: pass })
    expect(await asks(page), events.join(' ')).toEqual({ status: 200, bound: true })
    expect(await cookie(context, pass)).toBeDefined()
  }
  await page.reload()
  await expect(page.getByText('ann, of corp')).toBeVisible()

  await press(page, 'Sign out')
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('You are signed out of acme')
  expect(await context.cookies(api)).toEqual([])

  // A second sign-in in the same browser is bound too.
  await signIn(page, events)
  expect(await asks(page), events.join(' ')).toEqual({ status: 200, bound: true })
})

/** A page of another site of the same domain, whose answer has an offer for our session. */
async function served(offer: string, then: () => Promise<void>) {
  const file = (name: string) => readFileSync(`${process.env.SIBLING_FILES!}/${name}`)
  const headers = { 'content-type': 'text/html', 'secure-session-registration': offer }
  const server = createServer({ key: file('key.pem'), cert: file('cert.pem') }, (_, answer) => {
    answer.writeHead(200, headers).end('<!doctype html><title>blog</title>')
  })
  await new Promise<void>((there) =>
    server.listen(Number(process.env.SIBLING_PORT), '127.0.0.1', there),
  )
  try {
    await then()
  } finally {
    server.close()
    server.closeAllConnections()
  }
}

test('a site of the same domain cannot end the session by an offer for our route', async ({
  page,
}) => {
  test.setTimeout(90_000)
  const context = page.context()
  const events = await said(page)
  await signIn(page, events)
  const path = `${current}:register`
  await served(`(ES256);path="${path}";challenge="c";authorization="a"`, async () => {
    const other = await context.newPage()
    const theirs = await said(other)
    await other.goto(sibling)
    for (let tried = 0; tried < 50 && !theirs.length; tried++) await other.waitForTimeout(200)
    // Chrome asked, and was refused for the page's origin.
    expect(theirs.join(' ')).toMatch(/current:register","responseError":403/)
    await other.close()
  })
  await context.clearCookies({ name: pass })
  expect(await asks(page), events.join(' ')).toEqual({ status: 200, bound: true })
  expect(await cookie(context, pass)).toBeDefined()
})

test('a switch is bound beside the session at home, each by its own key', async ({
  page,
  browser,
}) => {
  test.setTimeout(90_000)
  const context = page.context()
  const events = await said(page)
  await signIn(page, events)
  const before = events.length
  const made = await page.evaluate(async (switches) => {
    const body = JSON.stringify({ organization: 'partner' })
    const headers = { 'content-type': 'application/json' }
    const told = await fetch(switches, { method: 'POST', credentials: 'include', headers, body })
    return told.status
  }, `${api}/v1/orgs/acme/sessions:switch`)
  expect(made).toBe(201)
  await given(page, passThere, events, before)
  const isBound = async () => {
    for (const org of ['partner', 'acme']) {
      expect(await asks(page, org), events.join(' ')).toEqual({ status: 200, bound: true })
    }
  }
  await isBound()

  const thief = await browser.newContext()
  await thief.addCookies([(await cookie(context, '__Host-torngat-session-partner'))!])
  const theirs = await thief.newPage()
  await theirs.goto(consolePage)
  expect((await asks(theirs, 'partner')).status).toBe(503)
  await thief.close()

  for (const name of [pass, passThere]) await context.clearCookies({ name })
  await isBound()
})
