import { readFileSync } from 'node:fs'

import type { Page } from '@playwright/test'

export const signInPage = 'http://signin.localhost:4173'
export const consolePage = 'http://console.localhost:4173'
const api = 'http://api.localhost:4173'

export const code = `torngate1.0123456789abcdef.${'5a'.repeat(32)}`
/** Of a program that waits to be let in: the hash of its secret, and what the API gives for it. */
export const hash = 'dSyXDVhV18p5iWfENsclhwYrwbkve1U3P76CMn-khSU'
export const programCode = 'c2VhbGVk.dGFn-_x'

export interface Answer {
  status?: number
  body?: object
  headers?: Record<string, string>
}
/** `nothing`: the connection breaks. `silence`: no answer ever comes. */
type Told = Answer | 'nothing' | 'silence'

/** An error as the API writes one. */
export const failure = (status: number, name: string, more: object = {}, headers = {}): Answer => ({
  status,
  body: { error: { code: status, message: 'A text that no page shows.', status: name, ...more } },
  headers,
})
export const refused = failure(401, 'UNAUTHENTICATED')
export const over = failure(400, 'FAILED_PRECONDITION')
export const busy = failure(503, 'UNAVAILABLE', {}, { 'retry-after': '1' })

const base64url = (text: string) => Buffer.from(text).toString('base64url')
export const challenge = {
  challenge: base64url('a challenge of 32 bytes, made up'),
  rp_id: 'signin.localhost',
  sealed: 'sealed-1',
  expires_in: 60,
}
export const enrolment = {
  ...challenge,
  sealed: 'sealed-2',
  user_id: base64url('acme-emergency-1'),
  user_name: 'acme emergency',
  algorithms: [-7, -8, -257],
}
export const usual: Record<string, Answer> = {
  'POST emergency:challenge': { body: challenge },
  'POST emergency:challenge?purpose=enrolment': { body: challenge },
  [`POST emergency:challenge?purpose=program&program=${hash}`]: { body: challenge },
  'POST emergency:signInProgram': { body: { code: programCode, expires_in: 60 } },
  'POST emergency:signIn': { status: 201, body: {} },
  'POST emergency:beginEnrolment': { body: enrolment },
  'POST emergency:enrol': { body: { ...challenge, sealed: 'sealed-3' } },
  'POST emergency:confirmEnrolment': { body: {} },
  'POST sessions': { status: 201, body: {} },
  'GET whoami': { body: { kind: 'user', provider: 'emergency', subject: 'account' } },
  'GET sessions/current': { body: { expires_in: 3600 } },
  'DELETE sessions/current': { body: {} },
}

interface Schema {
  $ref?: string
  type?: string | string[]
  anyOf?: Schema[]
  oneOf?: Schema[]
  const?: unknown
  properties?: Record<string, Schema>
  required?: string[]
}
const contract = JSON.parse(readFileSync('../api/openapi/customer.json', 'utf8'))

/** What of `value` does not fit the API's own description. */
function unfit(schema: Schema, value: unknown, at: string): string[] {
  if (schema.$ref) return unfit(contract.components.schemas[schema.$ref.split('/')[3]!], value, at)
  const some = schema.anyOf ?? schema.oneOf
  if (some) {
    const all = some.map((one) => unfit(one, value, at))
    return all.find((one) => one.length === 0) ?? all[0]!
  }
  if (![schema.type].flat().includes(value === null ? 'null' : typeof value)) return [at]
  if ('const' in schema && schema.const !== value) return [at]
  if (typeof value !== 'object' || value === null) return []
  const fields = schema.properties ?? {}
  return [
    ...(schema.required ?? []).filter((name) => !(name in value)).map((name) => `${at}.${name}`),
    ...Object.entries(value).flatMap(([name, one]) =>
      fields[name] ? unfit(fields[name], one, `${at}.${name}`) : [`${at}.${name}?`],
    ),
  ]
}

/** An API that answers as it is told: by act, a list one after another and its last one from then on. */
export class Api {
  readonly asked: { act: string; body: Record<string, unknown> | null }[] = []
  /** The bearers it got. */
  readonly tokens: string[] = []
  /** Where the pages may go and ask. */
  readonly sites = [signInPage, consolePage, api]
  /** What a page did that it must not. */
  readonly wrong: string[] = []
  readonly console: string[] = []
  readonly answers: Record<string, Told | Told[]> = {}

  acts = () => this.asked.map(({ act }) => act.replace(/^POST emergency:/, ''))
  body = (act: string) => this.asked.filter((one) => one.act === act).at(-1)?.body

  /** `kept`: what a page may leave in the storage of its tab. */
  async play(page: Page, kept = '') {
    await page.addInitScript((kept) => {
      document.addEventListener('securitypolicyviolation', (event) => {
        console.log(`violation: ${event.effectiveDirective}`)
      })
      const { setItem } = Storage.prototype
      Storage.prototype.setItem = function (key, value) {
        if (key === kept && this === sessionStorage) setItem.call(this, key, value)
        else console.log(`stored: ${key}`)
      }
    }, kept)
    page.on('console', (message) => {
      this.console.push(message.text())
      if (/^(violation|stored): /.test(message.text())) this.wrong.push(message.text())
    })
    page.on('pageerror', (error) => this.wrong.push(error.message))
    page.on('request', (request) => {
      const { origin, href } = new URL(request.url())
      if (!this.sites.includes(origin)) this.wrong.push(`asks ${href}`)
    })
    await page.route(`${api}/**`, async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      const [, org, rest] = /^\/v1\/orgs\/([^/]+)\/(.*)$/.exec(url.pathname) ?? []
      const act = `${request.method()} ${org === 'acme' ? '' : `${org}:`}${rest}${url.search}`
      const body = request.postDataJSON()
      const bearer = await request.headerValue('authorization')
      if (bearer) this.tokens.push(bearer)
      this.asked.push({ act, body })
      const described = contract.paths[`/v1/orgs/{org}/${rest}`]?.[request.method().toLowerCase()]
      if (!described) this.wrong.push(`no such act: ${act}`)
      const schema = described?.requestBody?.content['application/json'].schema
      this.wrong.push(...(schema ? unfit(schema, body, act) : body ? [`${act}: a body`] : []))
      const told = this.answers[act] ?? usual[act]
      const answer = Array.isArray(told) ? (told.length > 1 ? told.shift() : told[0]) : told
      if (answer === 'silence') return
      if (!answer || answer === 'nothing') return route.abort()
      return route.fulfill({
        status: answer.status ?? 200,
        json: answer.body,
        headers: {
          'access-control-allow-origin': (await request.headerValue('origin')) ?? '',
          'access-control-allow-credentials': 'true',
          'access-control-expose-headers': 'retry-after',
          ...answer.headers,
        },
      })
    })
  }
}

/** A made-up security key, plugged in until it is taken away. */
export async function plugIn(page: Page, { hasPin = true, isTouched = true } = {}) {
  const browser = await page.context().newCDPSession(page)
  await browser.send('WebAuthn.enable')
  const { authenticatorId } = await browser.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'usb',
      hasResidentKey: true,
      hasUserVerification: hasPin,
      isUserVerified: isTouched,
    },
  })
  const credentials = async () =>
    (await browser.send('WebAuthn.getCredentials', { authenticatorId })).credentials
  return {
    passkeys: credentials,
    setTouched: (isUserVerified: boolean) =>
      browser.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified }),
    put: (credential: Awaited<ReturnType<typeof credentials>>[number]) =>
      browser.send('WebAuthn.addCredential', { authenticatorId, credential }),
    takeAway: () => browser.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId }),
  }
}
