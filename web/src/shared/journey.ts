/**
 * What a sign-in with an identity provider leaves for the next page on its way: the one thing that is
 * kept in the browser's storage (eslint.config.js lets this file alone). It is of this tab, and the
 * page that arrives takes it away before it does anything else.
 */

import { Problem } from './problem'

/** `SignInProvider` of the API. */
export interface Provider {
  name: string
  issuer: string
  client_id: string
  scopes: string[]
  /** The API asks for the token: the provider wants a secret with the code. */
  server_finishes?: boolean
}

interface Way {
  org: string
  provider: Provider
}

/** The person pressed the button of this provider, and is on the way to its page. */
export interface Chosen extends Way {
  at: 'chosen'
}

/** The person was sent to the provider, whose answer has to fit this. */
export interface Sent extends Way {
  at: 'sent'
  tokenEndpoint: string
  /** Whether the provider says that it names itself in its answers. */
  namesItself: boolean
  state: string
  nonce: string
  verifier: string
}

const KEY = 'torngat-sign-in'
/** For somebody who has to find a second factor first. */
const LONGEST = 10 * 60_000

/**
 * The page of this way, and the one address that its provider sends people back to. Each provider has
 * its own, so an answer of one is never taken to another (RFC 9700, 4.4.2.2).
 */
export const pathOf = ({ org, provider }: Way) => `/sso/${org}/${provider.name}`

/** `use` of the storage, which a browser can refuse to a site, or have full. */
function kept<Result>(use: (storage: Storage) => Result): Result {
  try {
    return use(window.sessionStorage)
  } catch {
    throw new Problem('noStorage')
  }
}

export function leave(step: Chosen | Sent) {
  const text = JSON.stringify({ ...step, until: Date.now() + LONGEST })
  kept((storage) => storage.setItem(KEY, text))
}

/** What the page before left; `null`: nothing, or too long ago. */
export function take(): Chosen | Sent | null {
  const left = kept((storage) => {
    const left = storage.getItem(KEY)
    storage.removeItem(KEY)
    return left
  })
  const step = JSON.parse(left ?? 'null') as ((Chosen | Sent) & { until: number }) | null
  return step && Date.now() < step.until ? step : null
}
