import { Problem } from '../shared/problem'
import type { Waits } from '../shared/request'

/** `EmergencyChallenge` of the API. */
export interface Challenge {
  challenge: string
  rp_id: string
  sealed: string
  expires_in: number
}

/** One that came: until when it can be answered, by this computer's clock. */
export type Until<Asked> = Asked & { until: number }

/** `EmergencyEnrolment`. */
export interface Enrolment extends Challenge {
  user_id: string
  user_name: string
  algorithms: number[]
  exclude_credentials?: string[]
}

/** `EmergencySignInRequest`: what a passkey answers. */
export interface Shown {
  sealed: string
  credential_id: string
  client_data_json: string
  authenticator_data: string
  signature: string
  user_handle: string
}

/** `EnrolEmergencyPasskey`, but for the code. */
interface Made {
  sealed: string
  client_data_json: string
  attestation_object: string
}

/** Base64url without padding, as the API writes bytes. */
function toText(bytes: ArrayBuffer): string {
  const text = btoa(String.fromCharCode(...new Uint8Array(bytes)))
  return text.replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '')
}

function toBytes(text: string): Uint8Array<ArrayBuffer> {
  const plain = atob(text.replaceAll('-', '+').replaceAll('_', '/'))
  return Uint8Array.from(plain, (one) => one.charCodeAt(0))
}

const problems: Record<string, Problem['kind']> = {
  // For reasons that a browser does not tell apart: no device, no touch in time, a no.
  NotAllowedError: 'untouched',
  AbortError: 'untouched',
  // By the browser's own timer, which can be ahead of the clock, or the clock was set back.
  TimeoutError: 'over',
  InvalidStateError: 'there',
  ConstraintError: 'cannot',
  NotSupportedError: 'cannot',
}

/**
 * Asks the browser for a passkey, for as long as the challenge lasts: a browser may wait longer. What
 * it says instead is told as a [`Problem`].
 */
async function asked(
  { signal: left, onDevice }: Waits,
  until: number,
  ask: (signal: AbortSignal, timeout: number) => Promise<Credential | null>,
): Promise<PublicKeyCredential> {
  if (!window.PublicKeyCredential) throw new Problem('noPasskeys')
  const time = until - Date.now()
  if (time <= 0) throw new Problem('over')
  onDevice(true)
  try {
    const signal = AbortSignal.any([left, AbortSignal.timeout(time)])
    return (await ask(signal, time)) as PublicKeyCredential
  } catch (error) {
    left.throwIfAborted()
    if (Date.now() >= until) throw new Problem('over')
    throw new Problem(problems[error instanceof Error ? error.name : ''] ?? 'failed')
  } finally {
    onDevice(false)
  }
}

/** Has a person show a passkey, whichever of this site they choose. */
export async function show(challenge: Until<Challenge>, waits: Waits): Promise<Shown> {
  const passkey = await asked(waits, challenge.until, (signal, timeout) =>
    navigator.credentials.get({
      signal,
      publicKey: {
        challenge: toBytes(challenge.challenge),
        rpId: challenge.rp_id,
        userVerification: 'required',
        timeout,
      },
    }),
  )
  const answer = passkey.response as AuthenticatorAssertionResponse
  return {
    sealed: challenge.sealed,
    credential_id: toText(passkey.rawId),
    client_data_json: toText(answer.clientDataJSON),
    authenticator_data: toText(answer.authenticatorData),
    signature: toText(answer.signature),
    // Not there: a passkey that a sign-in would not find. The API refuses it.
    user_handle: answer.userHandle ? toText(answer.userHandle) : '',
  }
}

/** Has a person make a passkey: its id beside what the API gets. */
export async function make(
  asks: Until<Enrolment>,
  waits: Waits,
): Promise<{ id: string; made: Made }> {
  const passkey = await asked(waits, asks.until, (signal, timeout) =>
    navigator.credentials.create({
      signal,
      publicKey: {
        challenge: toBytes(asks.challenge),
        rp: { id: asks.rp_id, name: asks.rp_id },
        user: { id: toBytes(asks.user_id), name: asks.user_name, displayName: asks.user_name },
        pubKeyCredParams: asks.algorithms.map((alg) => ({ type: 'public-key', alg })),
        excludeCredentials: (asks.exclude_credentials ?? []).map((id) => ({
          type: 'public-key',
          id: toBytes(id),
        })),
        authenticatorSelection: {
          residentKey: 'required',
          requireResidentKey: true,
          userVerification: 'required',
        },
        attestation: 'none',
        timeout,
      },
    }),
  )
  const answer = passkey.response as AuthenticatorAttestationResponse
  const made = {
    sealed: asks.sealed,
    client_data_json: toText(answer.clientDataJSON),
    attestation_object: toText(answer.attestationObject),
  }
  return { id: toText(passkey.rawId), made }
}
