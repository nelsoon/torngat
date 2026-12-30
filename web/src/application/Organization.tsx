import { useQuery } from '@tanstack/react-query'
import { useEffect, useState, type ReactNode } from 'react'

import { signInTo } from '../shared/config'
import { Go, Going, Press, Shell, Title, Trouble, Words } from '../shared/parts'
import { Problem } from '../shared/problem'
import { request, type Waits } from '../shared/request'
import { useTask } from '../shared/useTask'
import { strings } from '../strings'

const text = strings.application

/** How long before the end of a session it is said. */
const WARNED_MINUTES = 5

/** Of `WhoAmI` for a person, what is shown. */
interface Who {
  provider: string
  subject: string
  /** Of a local user, whose subject says nothing to anybody. */
  user_name?: string
}

async function look(org: string, waits: Pick<Waits, 'signal' | 'onWait'>) {
  const asked = Date.now()
  const [who, session] = await Promise.all([
    request<Who>('GET', `/v1/orgs/${org}/whoami`, waits),
    request<{ expires_in: number }>('GET', `/v1/orgs/${org}/sessions/current`, waits),
  ])
  // By this computer's clock, whatever it says: from the seconds that were left.
  return { who, ends: asked + session.expires_in * 1000 }
}

/** Who it is, and what they cannot do here. */
function shown({ provider, subject }: Who) {
  if (provider === 'emergency') return { as: text.emergencyAccount, cannot: text.emergencyCannot }
  if (provider === 'local') return { as: text.localUser, cannot: text.localCannot }
  return { as: text.person(subject, provider), cannot: text.nothingHere }
}

/** The time, looked at again and again and not waited for: a computer may have slept. */
function useNow(): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [])
  return now
}

/** Who is signed in to an organization, and until when. The console begins here later. */
export function Organization({ org }: { org: string }) {
  const now = useNow()
  const [wait, setWait] = useState(0)
  const [isOut, setIsOut] = useState(false)
  const leaving = useTask()
  const { data, error, isFetching, refetch } = useQuery({
    queryKey: ['session', org],
    queryFn: ({ signal }) => look(org, { signal, onWait: setWait }),
    enabled: !isOut,
    // `request` does what can be done by itself. Asked also when the browser thinks that it is offline.
    retry: false,
    networkMode: 'always',
    gcTime: 0,
  })
  const kind = error instanceof Problem ? error.kind : error && 'failed'

  if (isOut) return <SignInAgain org={org}>{text.signedOut(org)}</SignInAgain>
  if (data && (now >= data.ends || kind === 'refused')) {
    return <SignInAgain org={org}>{text.over(org)}</SignInAgain>
  }
  if (kind === 'refused') return <SignInAgain org={org}>{text.nobody(org)}</SignInAgain>
  if (!data) {
    return (
      <Shell>
        {kind && (
          <>
            <Title key="not">{text.notShown(org)}</Title>
            <Trouble>{strings.problems[kind](org)}</Trouble>
            <Press busy={isFetching} onPress={() => void refetch()}>
              {text.again}
            </Press>
          </>
        )}
        <Going busy={isFetching} wait={wait} doing={text.looking} />
      </Shell>
    )
  }

  const { who, ends } = data
  const { as, cannot } = shown(who)
  const minutes = Math.ceil((ends - now) / 60_000)
  const signOut = () =>
    leaving.run(async (waits) => {
      await request('DELETE', `/v1/orgs/${org}/sessions/current`, waits).catch((error) => {
        // There is no session any more.
        if (!(error instanceof Problem && error.kind === 'refused')) throw error
      })
      setIsOut(true)
    })
  return (
    <Shell>
      <Words>{text.signedInTo}</Words>
      <Title key="in">{org}</Title>
      <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2">
        <dt>{text.as}</dt>
        <dd className="break-words">
          {isEmergency
            ? text.emergencyAccount
            : (who.user_name ?? text.person(who.subject, who.provider))}
        </dd>
        <dt>{text.until}</dt>
        <dd>{new Date(ends).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}</dd>
      </dl>
      <p role="status" className="font-medium">
        {minutes <= WARNED_MINUTES && text.ending(minutes)}
      </p>
      <Words>{cannot}</Words>
      {leaving.problem && (
        <Trouble>
          {text.notSignedOut} {strings.problems[leaving.problem](org)}
        </Trouble>
      )}
      <Press look="other" busy={leaving.busy} onPress={() => void signOut()}>
        {text.signOut}
      </Press>
    </Shell>
  )
}

function SignInAgain({ org, children }: { org: string; children: ReactNode }) {
  return (
    <Shell>
      <Title key="out">{children}</Title>
      <Go to={signInTo(org)}>{text.signIn}</Go>
    </Shell>
  )
}
