/** Why a step did not go on. What a person reads for each is in strings.ts. */
export type Kind =
  /** `401`: the API says no more. */
  | 'refused'
  /** What was typed or answered has a form that the API does not take. */
  | 'invalid'
  /** What was begun is over, or its answer does not hold: to begin again can help. */
  | 'over'
  | 'suspended'
  | 'inUse'
  /** Too many refusals from this address: a minute. */
  | 'tooMany'
  /** The person, or the organization, has as many sessions as they can. */
  | 'personFull'
  | 'organizationFull'
  | 'busy'
  /** No answer: whether anything was done is not known. */
  | 'unreachable'
  | 'failed'
  /** The browser: nobody touched the device in time, or they said no. */
  | 'untouched'
  /** The passkey that was shown is not the one that was just made. */
  | 'another'
  /** The device has a passkey of the account already. */
  | 'there'
  /** The device cannot make such a passkey. */
  | 'cannot'
  /** The browser has no passkeys. */
  | 'noPasskeys'
  /** What came back is no answer to a sign-in that this tab began, or came too late. */
  | 'notBegun'
  /** The browser keeps nothing for this site. */
  | 'noStorage'
  /** The identity provider did not let the person in. */
  | 'saidNo'
  /** The identity provider does not answer a page, or not as one does that signs people in. */
  | 'provider'

/** Of the browser and the device: the API was sent nothing, and what was begun goes on. */
export const ofTheDevice = (kind: Kind) =>
  ['untouched', 'another', 'there', 'cannot', 'noPasskeys'].includes(kind)

export class Problem extends Error {
  readonly kind: Kind
  constructor(kind: Kind) {
    super(kind)
    this.kind = kind
  }
}
