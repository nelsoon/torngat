import { Problem } from '../shared/problem'
import { request, type Waits } from '../shared/request'
import { make, show, type Challenge, type Enrolment, type Shown, type Until } from './passkey'
import type { Program } from './program'

/** The account that a step is about: the emergency account of `org`, or one of its local users'. */
export interface Account {
  org: string
  kind: 'emergency' | 'user'
}

/** What begins an enrolment without a passkey. A local user's code comes with their name. */
export interface Code {
  code: string
  user?: string
}

/** Asks for a challenge. `once` when the answer to one is in `body`. */
async function challenge<Asked extends Challenge>(
  of: Account,
  act: string,
  waits: Waits,
  body?: object,
  once = false,
): Promise<Until<Asked>> {
  const came = await request<Asked>('POST', at(of, act), waits, body, once)
  return { ...came, until: Date.now() + came.expires_in * 1000 }
}
/** `act` can have a query. */
function at({ org, kind }: Account, act: string) {
  const user = kind === 'user' ? `${act.includes('?') ? '&' : '?'}account=user` : ''
  return `/v1/orgs/${org}/emergency:${act}${user}`
}

/** Signs the account in: from then on the browser has the session's cookie. */
export async function signIn(of: Account, waits: Waits): Promise<void> {
  const answer = await show(await challenge(of, 'challenge', waits), waits)
  await request('POST', at(of, 'signIn'), waits, answer, true)
}

/** Has the passkey let `program` in: a code for it, and nothing for this browser. */
export async function signInProgram({ org, hash }: Program, waits: Waits): Promise<string> {
  const of: Account = { org, kind: 'emergency' }
  const asked = await challenge(of, `challenge?purpose=program&program=${hash}`, waits)
  const answer = await show(asked, waits)
  const { code } = await request<{ code: string }>(
    'POST',
    at(of, 'signInProgram'),
    waits,
    answer,
    true,
  )
  return code
}

/** Begins the enrolment of a passkey with a code. */
export const beginWithCode = (of: Account, code: Code, waits: Waits) =>
  challenge<Enrolment>(of, 'beginEnrolment', waits, code)

/** Begins that of one more, with a passkey that the account has. */
export async function beginWithPasskey(of: Account, waits: Waits) {
  const answer = await show(await challenge(of, 'challenge?purpose=enrolment', waits), waits)
  return challenge<Enrolment>(of, 'beginEnrolment', waits, { answer }, true)
}

/** A passkey that was made and does not count yet: it is asked for once more. */
export interface New {
  id: string
  asks: Until<Challenge>
}

/** Makes the passkey. */
export async function enrol(
  of: Account,
  begun: Until<Enrolment>,
  code: Code | undefined,
  waits: Waits,
): Promise<New> {
  const { id, made } = await make(begun, waits)
  return {
    id,
    asks: await challenge(of, 'enrol', waits, { ...code, ...made }, true),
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
  of: Account,
  answer: Shown,
  name: string,
  code: Code | undefined,
  waits: Waits,
) => request('POST', at(of, 'confirmEnrolment'), waits, { ...code, name, answer }, true)
