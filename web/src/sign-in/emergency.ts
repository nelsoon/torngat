import { request, type Waits } from '../shared/request'
import { make, show, type Challenge, type Enrolment } from './passkey'

const at = (org: string, act: string) => `/v1/orgs/${org}/emergency:${act}`

/** Signs the emergency account of `org` in: from then on the browser has the session's cookie. */
export async function signIn(org: string, waits: Waits): Promise<void> {
  const challenge = await request<Challenge>('POST', at(org, 'challenge'), waits)
  await request('POST', at(org, 'signIn'), waits, await show(challenge, waits.signal))
}

/** Begins the enrolment of a passkey with a code. */
export const beginWithCode = (org: string, code: string, waits: Waits) =>
  request<Enrolment>('POST', at(org, 'beginEnrolment'), waits, { code })

/** Begins that of one more, with a passkey that the account has. */
export async function beginWithPasskey(org: string, waits: Waits): Promise<Enrolment> {
  const challenge = await request<Challenge>('POST', at(org, 'challenge?purpose=enrolment'), waits)
  const answer = await show(challenge, waits.signal)
  return request<Enrolment>('POST', at(org, 'beginEnrolment'), waits, { answer })
}

/** Makes the passkey. What comes back asks for it once more: until then it counts for nothing. */
export async function enrol(
  org: string,
  begun: Enrolment,
  code: string | undefined,
  waits: Waits,
): Promise<Challenge> {
  const made = await make(begun, waits.signal)
  return request<Challenge>('POST', at(org, 'enrol'), waits, { ...(code && { code }), ...made })
}

/** The new passkey signs once, and is the account's. */
export async function confirm(
  org: string,
  asks: Challenge,
  name: string,
  code: string | undefined,
  waits: Waits,
): Promise<void> {
  const answer = await show(asks, waits.signal)
  const body = { ...(code && { code }), name, answer }
  await request('POST', at(org, 'confirmEnrolment'), waits, body)
}
