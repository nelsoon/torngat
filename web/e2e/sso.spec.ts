import { createHash } from 'node:crypto'

import AxeBuilder from '@axe-core/playwright'
import { expect, test as base, type Page } from '@playwright/test'

import { Api, busy, consolePage, failure, over, refused, signInPage, type Answer } from './played'
import { Provider } from './provider'

const COMPANY = 'Sign in with your company account'
const GO = 'Go to login.example.com'
const RETURN = `${signInPage}/sso/acme/corp`
const KEPT = 'torngat-sign-in'

/** `acme` signs in at `corp`. Every test ends with what no page may do. */
const test = base.extend<{ api: Api; corp: Provider }>({
  api: async ({ page }, use) => {
    const api = new Api()
    await api.play(page, KEPT)
    await use(api)
    expect(api.wrong).toEqual([])
    expect(await page.context().storageState()).toEqual({ cookies: [], origins: [] })
  },
  corp: [
    async ({ page, api }, use) => {
      const corp = new Provider('login.example.com')
      corp.clients['torngat-web'] = [RETURN]
      api.answers['GET signIn'] = waysTo(corp)
      api.answers['GET whoami'] = { body: { kind: 'user', provider: 'corp', subject: 'ann' } }
      await corp.play(page, api)
      await use(corp)
      // Neither the code, nor what it was given for, is left in the address or told to the console.
      const verifiers = corp.forms.map((form) => form.code_verifier!)
      for (const secret of ['code-1', 'access-1', ...verifiers]) {
        expect(`${api.console.join('\n')} ${page.url()}`).not.toContain(secret)
      }
    },
    { auto: true },
  ],
})

const waysTo = (...all: Provider[]): Answer => ({
  body: {
    providers: all.map(({ issuer }, n) => ({
      name: n ? `corp-${n}` : 'corp',
      issuer,
      client_id: 'torngat-web',
      scopes: ['profile', 'offline_access'],
    })),
  },
})

const press = (page: Page, name: string) => page.getByRole('button', { name, exact: true }).click()
const heading = (page: Page) => page.getByRole('heading', { level: 1 })
const trouble = (page: Page) => page.getByRole('alert')
const kept = (page: Page) => page.evaluate(() => Object.keys(sessionStorage))

async function choose(page: Page, org = 'acme') {
  await page.goto('about:blank')
  await page.goto(`${signInPage}/#${org}`)
  await press(page, COMPANY)
  await expect(heading(page)).toHaveText(`Sign in to ${org}`)
}

test('a person signs in at the identity provider and comes back', async ({ page, api, corp }) => {
  await choose(page)
  await press(page, GO)
  await expect(page).toHaveURL(`${consolePage}/orgs/acme`)
  await expect(page.getByText('ann, of corp')).toBeVisible()

  const asked = Object.fromEntries(corp.query)
  expect(asked).toEqual({
    response_type: 'code',
    client_id: 'torngat-web',
    redirect_uri: RETURN,
    // Nothing to renew the sign-in with is asked for.
    scope: 'openid profile',
    state: expect.stringMatching(/^[\w-]{43}$/),
    nonce: expect.stringMatching(/^torngatw1\.[\w-]{43}$/),
    code_challenge: expect.stringMatching(/^[\w-]{43}$/),
    code_challenge_method: 'S256',
  })
  // No secret, and the verifier only here.
  expect(corp.forms).toEqual([
    {
      grant_type: 'authorization_code',
      code: 'code-1',
      redirect_uri: RETURN,
      client_id: 'torngat-web',
      code_verifier: expect.stringMatching(/^[\w-]{43}$/),
    },
  ])
  expect(api.body('POST sessions')).toEqual({ grant: 'provider_token', client: 'web' })
  expect(api.tokens).toEqual([expect.stringMatching(/^Bearer e30\..*\.signature$/)])

  // Another sign-in shares nothing with it, and nothing is left behind.
  await choose(page)
  await press(page, GO)
  await expect(page).toHaveURL(`${consolePage}/orgs/acme`)
  for (const name of ['state', 'nonce', 'code_challenge']) {
    expect(corp.query.get(name), name).not.toBe(asked[name])
  }
  await page.goto(signInPage)
  expect(await kept(page)).toEqual([])
})

test('an address begins nothing, and asks nobody', async ({ page, api, corp }) => {
  for (const path of [
    '/sso/acme/corp',
    '/sso/acme/corp?code=code-1&state=x',
    '/sso/acme/corp?error=access_denied',
    '/sso/acme',
    '/sso/',
    '/sso/%2e%2e%2fx/y',
  ]) {
    await page.goto('about:blank')
    await page.goto(signInPage + path)
    await expect(trouble(page), path).toHaveText(/not begun here/)
    // What came in the address is gone from it.
    expect(page.url()).toBe(signInPage + path.split('?')[0])
  }
  await page.goto(`${signInPage}/#acme`)
  await expect(heading(page)).toHaveText('Sign in')
  expect(api.asked).toEqual([])
  expect(corp.forms).toEqual([])
})

test('an answer that is not the one to this sign-in is not used', async ({ page, corp }) => {
  for (const [title, answer] of Object.entries<(state: string) => Record<string, string>>({
    'another state': () => ({ code: 'code-1', state: 'x' }),
    'no state': () => ({ code: 'code-1' }),
    'no code': (state) => ({ state }),
    'another issuer': (state) => ({ code: 'code-1', state, iss: 'https://login.evil.example' }),
    'an error of another state': () => ({ error: 'access_denied', state: 'x' }),
  })) {
    corp.answer = answer
    await choose(page)
    await press(page, GO)
    await expect(trouble(page), title).toHaveText(/not begun here/)
    expect(await kept(page), title).toEqual([])
  }
  expect(corp.forms).toEqual([])
})

test('a value that comes twice is not used', async ({ page, corp }) => {
  corp.signIn = (query) => `${RETURN}?code=code-1&code=code-2&state=${query.get('state')}`
  await choose(page)
  await press(page, GO)
  await expect(trouble(page)).toHaveText(/not begun here/)
  expect(corp.forms).toEqual([])
})

test('a provider that says that it names itself has to', async ({ page, corp }) => {
  corp.described = { authorization_response_iss_parameter_supported: true }
  await choose(page)
  await press(page, GO)
  await expect(trouble(page)).toHaveText(/not begun here/)
  expect(corp.forms).toEqual([])
  corp.answer = (state) => ({ code: 'code-1', state, iss: corp.issuer })
  await page.getByRole('link', { name: 'Begin again' }).click()
  await expect(page.getByLabel('Organization')).toHaveValue('acme')
  await press(page, COMPANY)
  await press(page, GO)
  await expect(page).toHaveURL(`${consolePage}/orgs/acme`)
})

/**
 * `evil` has a provider of its own, with the client id of `acme`'s and a description that leads people
 * to acme's page: the code that acme's provider makes then must not reach evil (RFC 9700, 4.4).
 */
test.describe('an organization that would have the code of another one', () => {
  const evilOf = async (page: Page, api: Api) => {
    const evil = new Provider('login.evil.example')
    api.answers['GET evil:signIn'] = waysTo(evil)
    await evil.play(page, api)
    return evil
  }

  test('acme has not registered its return address', async ({ page, api, corp }) => {
    const evil = await evilOf(page, api)
    evil.described = { authorization_endpoint: `${corp.issuer}/authorize` }
    await choose(page, 'evil')
    await press(page, 'Go to login.evil.example')
    await expect(heading(page)).toHaveText('Refused')
    expect(corp.query.get('redirect_uri')).toBe(`${signInPage}/sso/evil/corp`)
    expect(evil.forms).toEqual([])
  })

  test('an answer at the return address of acme is not sent to it', async ({ page, api, corp }) => {
    const evil = await evilOf(page, api)
    // Its page sends the person on to acme's provider, with acme's return address.
    evil.signIn = (query) => {
      const more = new URLSearchParams(query)
      more.set('redirect_uri', RETURN)
      return `${corp.issuer}/authorize?${more}`
    }
    await choose(page, 'evil')
    await press(page, 'Go to login.evil.example')
    await expect(trouble(page)).toHaveText(/not begun here/)
    await expect(heading(page)).toHaveText('Signing in to acme')
    expect(corp.asked, 'acme made a code').toBeDefined()
    expect(evil.forms, 'evil got nothing').toEqual([])
    expect(corp.forms).toEqual([])
    expect(await kept(page)).toEqual([])
  })

  test('nor with that address in its own', async ({ page, api, corp }) => {
    const evil = await evilOf(page, api)
    const theirs = new URLSearchParams({ redirect_uri: RETURN })
    evil.described = { authorization_endpoint: `${corp.issuer}/authorize?${theirs}` }
    await choose(page, 'evil')
    await press(page, 'Go to login.evil.example')
    await expect(heading(page)).toHaveText('Refused')
    expect(corp.query.getAll('redirect_uri')).toEqual([`${signInPage}/sso/evil/corp`])
  })
})

test('what a provider says of itself has to fit', async ({ page, corp }) => {
  for (const described of [
    { issuer: 'https://login.example.com/' },
    { authorization_endpoint: 'http://login.example.com/authorize' },
    { authorization_endpoint: 'javascript:alert(1)' },
    { authorization_endpoint: undefined },
    { token_endpoint: 'https://ann:pin@login.example.com/token' },
    { token_endpoint: 'https://login.example.com/token#x' },
    { token_endpoint: '/token' },
  ]) {
    corp.described = described
    await choose(page)
    await press(page, GO)
    const title = JSON.stringify(described)
    await expect(trouble(page), title).toHaveText(/cannot be used from here/)
    // What its administrator has to set.
    await expect(page.getByText(`exactly this return address: ${RETURN}`)).toBeVisible()
  }
  expect(corp.query.size).toBe(0)
})

test('a provider that no page can ask', async ({ page, corp }) => {
  corp.isOpen = false
  await choose(page)
  await press(page, GO)
  await expect(trouble(page)).toHaveText(/not set up for a browser/)
})

for (const error of [
  'invalid_scope',
  'invalid_request',
  'unauthorized_client',
  'unsupported_response_type',
  'server_error',
  'temporarily_unavailable',
  'interaction_required',
]) {
  test(`the provider answers ${error}: the address to register is said`, async ({ page, corp }) => {
    corp.answer = (state) => ({ error, state })
    await choose(page)
    await press(page, GO)
    await expect(trouble(page)).toContainText('is not set up for a browser.')
    await expect(page.getByText(`exactly this return address: ${RETURN}`)).toBeVisible()
    expect(corp.forms).toEqual([])
  })
}

for (const [what, path] of [
  ['description', '/.well-known/openid-configuration'],
  ['token', '/token'],
] as const) {
  for (const status of [302, 307]) {
    test(`a ${what} that is elsewhere (${status}) is not asked for there`, async ({
      page,
      corp,
    }) => {
      const other = 'https://elsewhere.localhost:1'
      const asked: string[] = []
      page.on('request', (request) => asked.push(request.url()))
      await page.route(corp.issuer + path, (route) =>
        route.fulfill({
          status,
          headers: { location: `${other}${path}`, 'access-control-allow-origin': '*' },
        }),
      )
      await choose(page)
      await press(page, GO)
      await expect(trouble(page)).toContainText('cannot be used from here')
      expect(asked).toContain(corp.issuer + path)
      expect(asked.filter((url) => url.startsWith(other))).toEqual([])
    })
  }
}

const NOTHING_KEPT = 'Your browser does not let this page keep anything.'

test('a browser that keeps nothing: said where the provider is chosen', async ({ page, corp }) => {
  // As where site data is blocked: the storage itself is refused.
  await page.addInitScript(() =>
    Object.defineProperty(window, 'sessionStorage', {
      get: () => {
        throw new DOMException('denied', 'SecurityError')
      },
    }),
  )
  await choose(page)
  await press(page, GO)
  await expect(trouble(page)).toContainText(NOTHING_KEPT)
  await expect(page).toHaveURL(`${signInPage}/#acme`)
  // And at the page that would read it.
  await page.goto(RETURN)
  await expect(trouble(page)).toContainText(NOTHING_KEPT)
  expect(corp.query.size).toBe(0)
})

test('a storage that is full on the way: nobody is sent to the provider', async ({
  page,
  corp,
}) => {
  await page.addInitScript(() => {
    if (!location.pathname.startsWith('/sso/')) return
    Storage.prototype.setItem = () => {
      throw new DOMException('full', 'QuotaExceededError')
    }
  })
  await choose(page)
  await press(page, GO)
  await expect(trouble(page)).toContainText(NOTHING_KEPT)
  await expect(page.getByRole('link', { name: 'Begin again' })).toBeVisible()
  expect(corp.query.size).toBe(0)
})

for (const [title, set, words] of [
  [
    'a no at the provider',
    { answer: (state: string) => ({ error: 'access_denied', state }) },
    "Your company's sign-in did not let you in.",
  ],
  [
    'a code that is over',
    { token: { status: 400, body: { error: 'invalid_grant' } } },
    'That took too long',
  ],
  [
    'a client that has a secret',
    { token: { status: 401, body: { error: 'invalid_client' } } },
    'is not set up for a browser.',
  ],
  ['no token', { token: { body: { access_token: 'access-1' } } }, 'is not set up for a browser.'],
  ['no answer that can be read', { token: { body: null } }, 'is not set up for a browser.'],
  ['the token of another sign-in', { claims: { nonce: 'torngatw1.x' } }, 'was not begun here'],
  ['a token without a nonce', { claims: { nonce: undefined } }, 'was not begun here'],
  ['a token that is none', { token: { body: { id_token: 'x' } } }, 'was not begun here'],
] satisfies [string, Partial<Provider>, string][]) {
  test(`${title}: nothing is sent to the platform`, async ({ page, api, corp }) => {
    Object.assign(corp, set)
    await choose(page)
    await press(page, GO)
    await expect(trouble(page)).toContainText(words)
    expect(api.acts()).toEqual(['GET signIn'])
    // The page loaded again does nothing twice.
    const forms = corp.forms.length
    await page.reload()
    await expect(trouble(page)).toHaveText(/not begun here/)
    expect(corp.forms).toHaveLength(forms)
  })
}

const full = (reason: string) => failure(429, 'RESOURCE_EXHAUSTED', { details: [{ reason }] })
for (const [title, answer, words] of [
  ['a token that is refused', refused, "did not accept your company's sign-in"],
  ['a client that was changed', over, 'the sign-in was changed meanwhile'],
  ['sessions of the command line', full('PERSON_SESSIONS_FULL'), 'torngat logout'],
  ['a full organization', full('ORGANIZATION_SESSIONS_FULL'), 'acme has as many sessions'],
  ['too many refusals', failure(429, 'RESOURCE_EXHAUSTED'), 'Wait a minute'],
  ['no answer', 'nothing', 'The platform cannot be reached.'],
] as const) {
  test(`${title}: said, and the way to begin again`, async ({ page, api }) => {
    api.answers['POST sessions'] = answer
    await choose(page)
    await press(page, GO)
    await expect(trouble(page)).toContainText(words)
    await expect(trouble(page)).toBeFocused()
    await page.getByRole('link', { name: 'Begin again' }).click()
    await expect(page).toHaveURL(`${signInPage}/#acme`)
    expect(api.acts().filter((act) => act === 'POST sessions')).toHaveLength(1)
  })
}

test('a platform that is busy is asked again, with the same token', async ({ page, api, corp }) => {
  api.answers['POST sessions'] = [busy, { status: 201, body: {} }]
  await choose(page)
  await press(page, GO)
  await expect(page).toHaveURL(`${consolePage}/orgs/acme`)
  expect(api.tokens).toHaveLength(2)
  expect(corp.forms).toHaveLength(1)
})

/** The provider's client has a secret, so the platform is given the code. */
const withASecret = (corp: Provider): Answer => {
  const { providers } = waysTo(corp).body as { providers: object[] }
  return { body: { providers: providers.map((one) => ({ ...one, server_finishes: true })) } }
}

test('a provider that wants a secret: the platform is given the code', async ({
  page,
  api,
  corp,
}) => {
  api.answers['GET signIn'] = withASecret(corp)
  await choose(page)
  await press(page, GO)
  await expect(page).toHaveURL(`${consolePage}/orgs/acme`)
  const sent = api.body('POST sessions')!
  expect(sent).toEqual({
    grant: 'provider_code',
    client: 'web',
    provider: 'corp',
    code: 'code-1',
    code_verifier: expect.stringMatching(/^[\w-]{43}$/),
    nonce: corp.query.get('nonce'),
  })
  // It is the one that the provider was asked with.
  const hash = createHash('sha256').update(String(sent.code_verifier)).digest('base64url')
  expect(hash).toBe(corp.query.get('code_challenge'))
  // The page asks the provider for nothing, and has no token.
  expect(corp.forms).toEqual([])
  expect(api.tokens).toEqual([])
  expect(`${api.console.join('\n')} ${page.url()}`).not.toContain(sent.code_verifier)
})

test('the answer to another sign-in is not given to the platform', async ({ page, api, corp }) => {
  api.answers['GET signIn'] = withASecret(corp)
  corp.answer = () => ({ code: 'code-1', state: 'x' })
  await choose(page)
  await press(page, GO)
  await expect(trouble(page)).toHaveText(/not begun here/)
  expect(api.acts()).toEqual(['GET signIn'])
})

const unfinished = failure(503, 'UNAVAILABLE', { details: [{ reason: 'SIGN_IN_NOT_FINISHED' }] })
for (const [title, answer, words] of [
  ['a sign-in that was not finished', unfinished, "tell your organization's administrator"],
  ['a platform that says nothing of again', failure(503, 'UNAVAILABLE'), 'The platform is busy.'],
  ['a refused code', refused, 'That took too long'],
  ['no answer', 'nothing', 'The platform cannot be reached.'],
] as const) {
  test(`${title}: the code is not sent again`, async ({ page, api, corp }) => {
    api.answers['GET signIn'] = withASecret(corp)
    api.answers['POST sessions'] = answer
    await choose(page)
    await press(page, GO)
    await expect(trouble(page)).toContainText(words)
    await expect(page.getByRole('link', { name: 'Begin again' })).toBeVisible()
    // Longer than the wait that a busy platform asks for (below).
    await page.waitForTimeout(1500)
    await page.reload()
    await expect(trouble(page)).toHaveText(/not begun here/)
    expect(api.acts().filter((act) => act === 'POST sessions')).toHaveLength(1)
  })
}

test('a busy platform that did nothing: the same code again, then signed in', async ({
  page,
  api,
  corp,
}) => {
  api.answers['GET signIn'] = withASecret(corp)
  api.answers['POST sessions'] = [busy, { status: 201, body: {} }]
  await choose(page)
  await press(page, GO)
  await expect(page).toHaveURL(`${consolePage}/orgs/acme`)
  const sent = api.asked.filter(({ act }) => act === 'POST sessions')
  expect(sent).toHaveLength(2)
  expect(sent[1]).toEqual(sent[0])
  expect(corp.forms).toEqual([])
})

test('a platform that waits for the provider is waited for', async ({ page, api, corp }) => {
  api.answers['GET signIn'] = withASecret(corp)
  api.answers['POST sessions'] = 'silence'
  await choose(page)
  await press(page, GO)
  await expect.poll(() => api.acts()).toContain('POST sessions')
  // Longer than any other request may take.
  await page.waitForTimeout(16_000)
  await expect(trouble(page)).toHaveCount(0)
})

test('too long at the provider', async ({ page, corp }) => {
  // Ten minutes later on the page that is come back to.
  await page.addInitScript(() => {
    const now = Date.now
    if (location.search && location.pathname.startsWith('/sso/')) {
      Date.now = () => now() + 10 * 60_000
    }
  })
  await choose(page)
  await press(page, GO)
  await expect(trouble(page)).toHaveText(/not begun here, or is over/)
  expect(corp.forms).toEqual([])
})

test('an organization where nobody signs in so', async ({ page, api }) => {
  api.answers['GET signIn'] = { body: { providers: [] } }
  await page.goto(`${signInPage}/#acme`)
  await press(page, COMPANY)
  await expect(heading(page)).toHaveText('Nobody signs in to acme here with a company account')
  await expect(heading(page)).toBeFocused()
  await press(page, 'Back')
  await expect(page.getByLabel('Organization')).toHaveValue('acme')
  // Another way in is still there.
  await press(page, 'Use the emergency account')
  await expect(heading(page)).toHaveText('Emergency account of acme')
})

test('the providers cannot be told', async ({ page, api }) => {
  api.answers['GET signIn'] = [failure(429, 'RESOURCE_EXHAUSTED'), refused, waysTo()]
  await page.goto(`${signInPage}/#acme`)
  await press(page, COMPANY)
  await expect(trouble(page)).toContainText('Wait a minute')
  await expect(trouble(page)).toBeFocused()
  await press(page, COMPANY)
  await expect(trouble(page)).toContainText("did not accept your company's sign-in")
  await press(page, COMPANY)
  await expect(heading(page)).toHaveText(/^Nobody signs in/)
})

test('several providers, two at one address', async ({ page, api, corp }) => {
  const other = new Provider('login.example.org')
  await other.play(page, api)
  api.answers['GET signIn'] = waysTo(corp, corp, other)
  corp.clients['torngat-web']!.push(`${signInPage}/sso/acme/corp-1`)
  await choose(page)
  await expect(page.getByRole('button', { name: /^Go to/ })).toHaveText([
    'Go to login.example.com (corp)',
    'Go to login.example.com (corp-1)',
    'Go to login.example.org (corp-2)',
  ])
  await press(page, 'Go to login.example.com (corp-1)')
  await expect(page).toHaveURL(`${consolePage}/orgs/acme`)
  expect(corp.query.get('redirect_uri')).toBe(`${signInPage}/sso/acme/corp-1`)
})

test('back from the provider: the page where it was chosen', async ({ page, corp }) => {
  corp.clients['torngat-web'] = []
  await choose(page)
  await press(page, GO)
  await expect(heading(page)).toHaveText('Refused')
  await page.goBack()
  await expect(page).toHaveURL(`${signInPage}/#acme`)
})

test('the page of the way back cannot use a passkey', async ({ page }) => {
  await page.goto(`${signInPage}/sso/acme/corp`)
  const why = await page.evaluate(() =>
    navigator.credentials.get({ publicKey: { challenge: new Uint8Array(32) } }).catch(String),
  )
  expect(why).toContain('publickey-credentials-get')
})

for (const colorScheme of ['light', 'dark'] as const) {
  test(`no step has an accessibility violation, ${colorScheme}`, async ({ page, corp }) => {
    if (colorScheme === 'dark') await page.setViewportSize({ width: 320, height: 640 })
    await page.emulateMedia({ colorScheme })
    const check = async () => {
      expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([])
      const wide = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)
      expect(wide).toBeLessThanOrEqual(0)
    }
    await choose(page)
    await check()
    corp.isOpen = false
    await press(page, GO)
    await expect(trouble(page)).toBeVisible()
    await check()
  })
}
