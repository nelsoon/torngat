import { toBytes, toText } from '../shared/bytes'
import { leave, pathOf, type Chosen, type Provider, type Sent } from '../shared/journey'
import { Problem } from '../shared/problem'
import { LONGEST_REQUEST, request, type Waits } from '../shared/request'

/** The platform asks the provider before it answers: longer than all that it waits for. */
const LONGEST_WITH_CODE = 45_000

/** 256 random bits. */
const random = () => toText(crypto.getRandomValues(new Uint8Array(32)))

/** Asks the provider, with nothing of the browser's but `form`, and follows it nowhere else. */
async function ask(url: string, left: AbortSignal, form?: Record<string, string>) {
  const unanswered = () => {
    left.throwIfAborted()
    // Not there, or it lets no page read its answer: a browser does not say which.
    throw new Problem('provider')
  }
  const answer = await fetch(url, {
    signal: AbortSignal.any([left, AbortSignal.timeout(LONGEST_REQUEST)]),
    credentials: 'omit',
    redirect: 'error',
    cache: 'no-store',
    ...(form && { method: 'POST', body: new URLSearchParams(form) }),
  }).catch(unanswered)
  const said = (await answer.json().catch(unanswered)) as Record<string, unknown> | null
  return { ok: answer.ok, said: said ?? {} }
}

/** An `https` address without credentials or a fragment, as a provider's are (RFC 6749, 3.1 and 3.2). */
function address(text: unknown): string {
  try {
    const { protocol, username, password, href } = new URL(String(text))
    if (protocol === 'https:' && !username && !password && !href.includes('#')) return href
  } catch {
    // No address at all.
  }
  throw new Problem('provider')
}

const back = (step: Chosen | Sent) => window.location.origin + pathOf(step)

/** Sends the person to the provider that they chose: the authorization code flow with PKCE (RFC 7636). */
export async function begin({ org, provider }: Chosen, { signal }: Waits) {
  const at = `${provider.issuer.replace(/\/$/, '')}/.well-known/openid-configuration`
  const { said } = await ask(at, signal)
  if (said.issuer !== provider.issuer) throw new Problem('provider')
  const to = new URL(address(said.authorization_endpoint))
  const sent: Sent = {
    at: 'sent',
    org,
    provider,
    tokenEndpoint: address(said.token_endpoint),
    namesItself: said.authorization_response_iss_parameter_supported === true,
    state: random(),
    // The API knows a sign-in of these pages by it.
    nonce: `torngatw1.${random()}`,
    verifier: random(),
  }
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(sent.verifier))
  const asks = {
    response_type: 'code',
    client_id: provider.client_id,
    redirect_uri: back(sent),
    scope: scopes(provider),
    state: sent.state,
    nonce: sent.nonce,
    code_challenge: toText(hash),
    code_challenge_method: 'S256',
  }
  // In place of what the address has under that name.
  for (const [name, value] of Object.entries(asks)) to.searchParams.set(name, value)
  leave(sent)
  // Not `assign`: who goes back from the provider comes to the page where they chose it.
  window.location.replace(to.href)
}

/** Without what renews a sign-in: the page keeps nothing to do it with. */
function scopes({ scopes }: Provider): string {
  const asked = new Set(['openid', ...scopes])
  asked.delete('offline_access')
  return [...asked].join(' ')
}

/** The code in the provider's `answer`, which has to be the one to what was `sent`. */
function codeOf(sent: Sent, answer: URLSearchParams): string {
  const [state, iss, error, code] = ['state', 'iss', 'error', 'code'].map((name) => {
    const all = answer.getAll(name)
    if (all.length > 1) throw new Problem('notBegun')
    return all[0]
  })
  if (state !== sent.state) throw new Problem('notBegun')
  // Who else answered, where the provider names itself (RFC 9207, 2.4).
  if (iss === undefined ? sent.namesItself : iss !== sent.provider.issuer) {
    throw new Problem('notBegun')
  }
  // Every other one is of the client, the request or the provider itself (RFC 6749, 4.1.2.1).
  if (error !== undefined) throw new Problem(error === 'access_denied' ? 'saidNo' : 'provider')
  if (!code) throw new Problem('notBegun')
  return code
}

/** Turns the provider's `answer` into a session: from then on the browser has its cookie. */
export async function finish(sent: Sent, answer: URLSearchParams, waits: Waits) {
  const code = codeOf(sent, answer)
  const sessions = `/v1/orgs/${sent.org}/sessions`
  if (sent.provider.server_finishes) {
    const asks = {
      grant: 'provider_code',
      client: 'web',
      provider: sent.provider.name,
      code,
      code_verifier: sent.verifier,
      nonce: sent.nonce,
    }
    // Sent again only when the API says so, which it does not once it has used the code.
    const made = request('POST', sessions, { ...waits, longest: LONGEST_WITH_CODE }, asks)
    await made.catch((error: unknown) => {
      // The code was used, or is too old.
      throw error instanceof Problem && error.kind === 'refused' ? new Problem('over') : error
    })
    return
  }
  const { ok, said } = await ask(sent.tokenEndpoint, waits.signal, {
    grant_type: 'authorization_code',
    code,
    redirect_uri: back(sent),
    client_id: sent.provider.client_id,
    code_verifier: sent.verifier,
  })
  // The code was used, or is too old.
  if (said.error === 'invalid_grant') throw new Problem('over')
  const token = said.id_token
  if (!ok || typeof token !== 'string') throw new Problem('provider')
  // The rest of the token is the API's to check, which has the provider's keys. This it cannot know.
  if (nonceOf(token) !== sent.nonce) throw new Problem('notBegun')
  const asks = { grant: 'provider_token', client: 'web' }
  await request('POST', sessions, waits, asks, false, token)
}

function nonceOf(token: string): unknown {
  try {
    const claims = new TextDecoder().decode(toBytes(token.split('.')[1] ?? ''))
    return (JSON.parse(claims) as { nonce?: unknown }).nonce
  } catch {
    return undefined
  }
}
