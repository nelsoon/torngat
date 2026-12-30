import { api } from './config'
import { Problem, type Kind } from './problem'

/** What a request tells the page that waits for it. */
export interface Waits {
  /** Ends it when the page is left. */
  signal: AbortSignal
  /** The seconds until it is sent again; 0 once it is. */
  onWait: (seconds: number) => void
  /** Whether it is a device that is waited for. */
  onDevice: (asked: boolean) => void
}

/** Sent again so many times by itself, and only when the API says that nothing was done. */
const AGAIN = 3
/** For a whole answer. */
export const LONGEST_REQUEST = 15_000
/** A longer wait is the person's to decide. */
const LONGEST_WAIT = 10

const kinds: Record<string, Kind> = {
  UNAUTHENTICATED: 'refused',
  INVALID_ARGUMENT: 'invalid',
  FAILED_PRECONDITION: 'over',
  ALREADY_EXISTS: 'inUse',
}

const reasons: Record<string, Kind> = {
  SUSPENDED: 'suspended',
  PERSON_SESSIONS_FULL: 'personFull',
  ORGANIZATION_SESSIONS_FULL: 'organizationFull',
  SIGN_IN_NOT_FINISHED: 'provider',
}

interface ErrorAnswer {
  error?: { status?: string; details?: { reason?: string }[] }
}

/** By the status and the reason alone: a text of the API is not shown, and may change. */
async function problem(answer: Response): Promise<Problem> {
  const { error } = (await answer.json().catch(() => ({}))) as ErrorAnswer
  const known = error?.details?.map(({ reason }) => reasons[reason ?? '']).find((kind) => kind)
  if (known) return new Problem(known)
  if (answer.status === 429) return new Problem(retryAfter(answer) ? 'busy' : 'tooMany')
  if (answer.status === 503) return new Problem('busy')
  return new Problem(kinds[error?.status ?? ''] ?? 'failed')
}

/** The seconds after which to come again: an answer with them says that nothing was done. */
function retryAfter(answer: Response): number {
  const again = answer.status === 429 || answer.status === 503
  const seconds = Number(answer.headers.get('retry-after'))
  return again && seconds > 0 ? seconds : 0
}

const pause = (seconds: number, signal: AbortSignal) =>
  new Promise<void>((resolve, reject) => {
    const timer = setTimeout(resolve, seconds * 1000)
    signal.addEventListener('abort', () => {
      clearTimeout(timer)
      reject(signal.reason)
    })
  })

/**
 * Asks the API, with the session's cookie if there is one. What has a device's answer in it is
 * `once`: its challenge may be spent also when the API says to come again. `token` is an identity
 * provider's, in place of a cookie. `longest`: for one whose answer may take longer than others.
 */
export async function request<Answer>(
  method: 'GET' | 'POST' | 'DELETE',
  path: string,
  {
    signal: left,
    onWait,
    longest = LONGEST_REQUEST,
  }: Pick<Waits, 'signal' | 'onWait'> & { longest?: number },
  body?: object,
  once = false,
  token?: string,
): Promise<Answer> {
  const unanswered = () => {
    left.throwIfAborted()
    throw new Problem('unreachable')
  }
  for (let again = 0; ; again++) {
    const signal = AbortSignal.any([left, AbortSignal.timeout(longest)])
    const answer = await fetch(api(path), {
      method,
      signal,
      credentials: 'include',
      ...(body && {
        headers: {
          'Content-Type': 'application/json',
          ...(token && { Authorization: `Bearer ${token}` }),
        },
        body: JSON.stringify(body),
      }),
    }).catch(unanswered)
    if (answer.ok) return (await answer.json().catch(unanswered)) as Answer
    const seconds = retryAfter(answer)
    if (once || !seconds || seconds > LONGEST_WAIT || again === AGAIN) throw await problem(answer)
    onWait(seconds)
    await pause(seconds, left)
    onWait(0)
  }
}
