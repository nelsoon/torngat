import { createHash } from 'node:crypto'

import type { Page, Request } from '@playwright/test'

import { signInPage, type Api } from './played'

interface Asked {
  redirect: string
  nonce: string
  challenge: string
  client: string
}

const base64url = (text: string) => Buffer.from(text).toString('base64url')

/**
 * An identity provider that the test plays, as strict as a real one: a client's return addresses to the
 * letter, the code once and only with its verifier, and no secret.
 */
export class Provider {
  readonly issuer: string
  /** The return addresses registered for each client. */
  readonly clients: Record<string, string[]> = {}
  /** Fields of its description that are other than usual; `undefined`: not there. */
  described: Record<string, unknown> = {}
  /** What it sends back in place of a code. */
  answer: (state: string) => Record<string, string> = (state) => ({ code: 'code-1', state })
  /** What it says in place of a token. */
  token?: { status?: number; body?: unknown }
  /** Claims of the token that are other than usual. */
  claims: Record<string, unknown> = {}
  /** Whether its answers are let read by a page. */
  isOpen = true
  readonly forms: Record<string, string>[] = []
  asked: Asked | undefined
  /** What was asked for at its page, the last time. */
  query = new URLSearchParams()

  constructor(host: string) {
    this.issuer = `https://${host}`
  }

  async play(page: Page, api: Api) {
    api.sites.push(this.issuer)
    await page.route(`${this.issuer}/**`, async (route) => {
      const request = route.request()
      const { pathname, searchParams } = new URL(request.url())
      // Nothing of the browser's is sent: no cookie, and not where it comes from.
      const { cookie, referer, authorization } = await request.allHeaders()
      if (cookie || referer?.startsWith(signInPage) || authorization)
        api.wrong.push(`more than asked: ${pathname}`)
      if (pathname === '/authorize') {
        const to = this.signIn(searchParams)
        // A page that goes on, and no redirect: of one the next request would not come here.
        const body = `<meta http-equiv="refresh" content="0;url=${to?.replaceAll('&', '&amp;')}">`
        return route.fulfill({ contentType: 'text/html', body: to ? body : '<h1>Refused</h1>' })
      }
      const [status, json] =
        pathname === '/token' ? this.give(request) : ([200, this.description()] as const)
      const headers = { 'access-control-allow-origin': this.isOpen ? '*' : this.issuer }
      return route.fulfill({ status, json, headers })
    })
  }

  description() {
    return {
      issuer: this.issuer,
      authorization_endpoint: `${this.issuer}/authorize`,
      token_endpoint: `${this.issuer}/token`,
      ...this.described,
    }
  }

  /** The person signs in: where the browser goes then, or `null` for a client that is not so registered. */
  signIn(query: URLSearchParams): string | null {
    this.query = query
    const of = (name: string) => query.get(name) ?? ''
    const redirect = of('redirect_uri')
    if (!this.clients[of('client_id')]?.includes(redirect)) return null
    this.asked = {
      redirect,
      nonce: of('nonce'),
      challenge: of('code_challenge'),
      client: of('client_id'),
    }
    return `${redirect}?${new URLSearchParams(this.answer(of('state')))}`
  }

  private give(request: Request): readonly [number, unknown] {
    const form = Object.fromEntries(new URLSearchParams(request.postData() ?? ''))
    this.forms.push(form)
    if (this.token) return [this.token.status ?? 200, this.token.body]
    const hash = createHash('sha256').update(form.code_verifier!).digest('base64url')
    const { asked } = this
    this.asked = undefined
    const fits =
      form.grant_type === 'authorization_code' &&
      form.code === 'code-1' &&
      form.redirect_uri === asked?.redirect &&
      form.client_id === asked?.client &&
      hash === asked?.challenge
    if (!asked || !fits) return [400, { error: 'invalid_grant' }]
    const claims = { iss: this.issuer, aud: asked.client, nonce: asked.nonce, ...this.claims }
    const token = `e30.${base64url(JSON.stringify(claims))}.signature`
    return [200, { id_token: token, access_token: 'access-1', token_type: 'Bearer' }]
  }
}
