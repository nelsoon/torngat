import { Problem } from '../shared/problem'
import { request, type Waits } from '../shared/request'
import { make, show, type Challenge, type Enrolment, type Shown, type Until } from './passkey'
import type { Program } from './program'

/** Asks for a challenge. `once` when the answer to one is in `body`. */
async function challenge<Asked extends Challenge>(
  org: string,
  act: string,
  waits: Waits,
  body?: object,
  once = false,
): Promise<Until<Asked>> {
  const came = await request<Asked>('POST', at(org, act), waits, body, once)
  return { ...came, until: Date.now() + came.expires_in * 1000 }
}
const at = (org: string, act: string) => `/v1/orgs/${org}/emergency:${act}`

/** Signs the emergency account of `org` in: from then on the browser has the session's cookie. */
export async function signIn(org: string, waits: Waits): Promise<void> {
  const answer = await show(await challenge(org, 'challenge', waits), waits)
  await request('POST', at(org, 'signIn'), waits, answer, true)
}

/** Has the passkey let `program` in: a code for it, and nothing for this browser. */
export async function signInProgram({ org, hash }: Program, waits: Waits): Promise<string> {
  const asked = await challenge(org, `challenge?purpose=program&program=${hash}`, waits)
  const answer = await show(asked, waits)
  const { code } = await request<{ code: string }>(
    'POST',
    at(org, 'signInProgram'),
    waits,
    answer,
    true,
  )
  return code
}

/** Begins the enrolment of a passkey with a code. */
export const beginWithCode = (org: string, code: string, waits: Waits) =>
  challenge<Enrolment>(org, 'beginEnrolment', waits, { code })

/** Begins that of one more, with a passkey that the account has. */
export async function beginWithPasskey(org: string, waits: Waits) {
  const answer = await show(await challenge(org, 'challenge?purpose=enrolment', waits), waits)
  return challenge<Enrolment>(org, 'beginEnrolment', waits, { answer }, true)
}

/** A passkey that was made and does not count yet: it is asked for once more. */
export interface New {
  id: string
  asks: Until<Challenge>
}

/** Makes the passkey. */
export async function enrol(
  org: string,
  begun: Until<Enrolment>,
  code: string | undefined,
  waits: Waits,
): Promise<New> {
  const { id, made } = await make(begun, waits)
  return {
    id,
    asks: await challenge(org, 'enrol', waits, { ...(code && { code }), ...made }, true),
  }
}

/** Has the new passkey signed with. */
export async function showNew({ id, asks }: New, waits: Waits): Promise<Shown> {
  const answer = await show(asks, waits)
  // The browser is not told which is wanted: this shows that it finds the new one by itself.
  if (answer.credential_id !== id) throw new Problem('another')
  return answer
}

/** With that the new passkey is the account's. */
export const confirm = (
  org: string,
  answer: Shown,
  name: string,
  code: string | undefined,
  waits: Waits,
) =>
  request('POST', at(org, 'confirmEnrolment'), waits, { ...(code && { code }), name, answer }, true)
