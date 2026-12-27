/** Why a step did not go on. What a person reads for each is in strings.ts. */
export type Kind =
  /** `401`: the API says no more. */
  | 'refused'
  /** What was begun is over, or its answer does not hold: to begin again can help. */
  | 'over'
  | 'frozen'
  | 'inUse'
  /** Too many refusals from this address: a minute. */
  | 'tooMany'
  | 'busy'
  /** No answer: whether anything was done is not known. */
  | 'unreachable'
  | 'failed'
  /** The browser: nobody touched the device in time, or they said no. */
  | 'untouched'
  /** The device has a passkey of the account already. */
  | 'there'
  /** The device cannot make such a passkey. */
  | 'cannot'
  /** The browser has no passkeys. */
  | 'noPasskeys'

export class Problem extends Error {
  readonly kind: Kind
  constructor(kind: Kind) {
    super(kind)
    this.kind = kind
  }
}
