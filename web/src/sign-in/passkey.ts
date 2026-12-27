import { Problem } from '../shared/problem'

/** `EmergencyChallenge` of the API. */
export interface Challenge {
  challenge: string
  rp_id: string
  sealed: string
  expires_in: number
}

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
export interface Made {
  sealed: string
  client_data_json: string
  attestation_object: string
}

/** Base64url without padding, as the API writes bytes. */
export function toText(bytes: ArrayBuffer): string {
  const text = btoa(String.fromCharCode(...new Uint8Array(bytes)))
  return text.replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '')
}

export function toBytes(text: string): Uint8Array<ArrayBuffer> {
  const plain = atob(text.replaceAll('-', '+').replaceAll('_', '/'))
  return Uint8Array.from(plain, (one) => one.charCodeAt(0))
}

const problems: Record<string, Problem['kind']> = {
  // For reasons that a browser does not tell apart: no device, no touch in time, a no.
  NotAllowedError: 'untouched',
  AbortError: 'untouched',
  InvalidStateError: 'there',
  ConstraintError: 'cannot',
  NotSupportedError: 'cannot',
}

/** Asks the browser for a passkey. What it says instead is told as a [`Problem`]. */
async function asked(
  signal: AbortSignal,
  ask: (passkeys: CredentialsContainer) => Promise<Credential | null>,
): Promise<PublicKeyCredential> {
  if (!window.PublicKeyCredential) throw new Problem('noPasskeys')
  try {
    return (await ask(navigator.credentials)) as PublicKeyCredential
  } catch (error) {
    signal.throwIfAborted()
    throw new Problem(problems[error instanceof Error ? error.name : ''] ?? 'failed')
  }
}

/** Has a person show a passkey, whichever of this site they choose. */
export async function show(challenge: Challenge, signal: AbortSignal): Promise<Shown> {
  const passkey = await asked(signal, (passkeys) =>
    passkeys.get({
      signal,
      publicKey: {
        challenge: toBytes(challenge.challenge),
        rpId: challenge.rp_id,
        userVerification: 'required',
        timeout: challenge.expires_in * 1000,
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

/** Has a person make a passkey. */
export async function make(asks: Enrolment, signal: AbortSignal): Promise<Made> {
  const passkey = await asked(signal, (passkeys) =>
    passkeys.create({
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
        timeout: asks.expires_in * 1000,
      },
    }),
  )
  const answer = passkey.response as AuthenticatorAttestationResponse
  return {
    sealed: asks.sealed,
    client_data_json: toText(answer.clientDataJSON),
    attestation_object: toText(answer.attestationObject),
  }
}
