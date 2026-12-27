import { useEffect, useState } from 'react'

import { applicationOf, isName } from '../shared/config'
import { Asks, Going, Press, Shell, Title, Trouble, useOrganization, Words } from '../shared/parts'
import { useTask } from '../shared/useTask'
import { strings } from '../strings'
import { signIn } from './emergency'
import { NewPasskey } from './NewPasskey'

const text = strings.signIn

type At = 'start' | 'emergency' | 'code' | 'another'

/** What the address fills in: nothing else of it is read. */
const named = () => window.location.hash.slice(1)

/**
 * The ways in, one step at a time. No device is asked for before a press on a button, so no address
 * and no other page can begin a sign-in.
 */
export function SignIn() {
  const [at, setAt] = useState<At>('start')
  const [org, setOrg] = useState(named)
  // Whether a step was left for this one, whose heading then gets the focus.
  const [moved, setMoved] = useState(false)
  const go = (next: At) => {
    setMoved(true)
    setAt(next)
  }
  useEffect(() => {
    // Not while a step is under way.
    if (at !== 'start') return
    const read = () => isName(named()) && setOrg(named())
    window.addEventListener('hashchange', read)
    return () => window.removeEventListener('hashchange', read)
  }, [at])
  const emergency = () => go('emergency')
  return (
    <Shell>
      {at === 'start' && (
        <Start
          key={org}
          org={org}
          first={!moved}
          onGo={(next, name) => {
            setOrg(name)
            go(next)
          }}
        />
      )}
      {at === 'emergency' && (
        <Emergency org={org} onAnother={() => go('another')} onBack={() => go('start')} />
      )}
      {at === 'code' && (
        <NewPasskey by="code" org={org} onSignIn={emergency} onBack={() => go('start')} />
      )}
      {at === 'another' && (
        <NewPasskey by="passkey" org={org} onSignIn={emergency} onBack={emergency} />
      )}
    </Shell>
  )
}

function Start({
  org,
  first,
  onGo,
}: {
  org: string
  first: boolean
  onGo: (next: At, org: string) => void
}) {
  const { field, withName } = useOrganization(org)
  return (
    <>
      <Title first={first}>{text.title}</Title>
      <Asks onSubmit={() => withName((name) => onGo('emergency', name))}>
        {field}
        <Press>{text.emergency}</Press>
      </Asks>
      <Press look="other" onPress={() => withName((name) => onGo('code', name))}>
        {text.code}
      </Press>
    </>
  )
}

function Emergency({
  org,
  onAnother,
  onBack,
}: {
  org: string
  onAnother: () => void
  onBack: () => void
}) {
  const { run, busy, wait, device, problem } = useTask()
  const start = () =>
    run(async (waits) => {
      await signIn(org, waits)
      window.location.assign(applicationOf(org))
    })
  return (
    <>
      <Title>{text.account(org)}</Title>
      <Words>{text.accountText}</Words>
      {problem && <Trouble>{strings.problems[problem](org)}</Trouble>}
      <Press busy={busy} onPress={start}>
        {text.withPasskey}
      </Press>
      <Going busy={busy} wait={wait} doing={device ? text.waiting : strings.asking} />
      <Press look="plain" onPress={onAnother}>
        {text.another}
      </Press>
      <Press look="plain" onPress={onBack}>
        {strings.back}
      </Press>
    </>
  )
}
