import { useEffect, useState } from 'react'

import { applicationOf, isName } from '../shared/config'
import { Asks, Going, Press, Shell, Title, Trouble, useOrganization, Words } from '../shared/parts'
import type { Provider } from '../shared/journey'
import { useTask } from '../shared/useTask'
import { problemOf, strings } from '../strings'
import { Company, providersOf } from './Company'
import { signIn, signInProgram, type Account } from './accountPasskeys'
import { NewPasskey } from './NewPasskey'
import { handOver, programIn, type Program } from './program'

const text = strings.signIn

type At = 'start' | 'company' | 'account' | 'code' | 'another'

/** What the address fills in: an organization, or a program that waits. Nothing else of it is read. */
const named = () => window.location.hash.slice(1)

/** The page of an address that names a program has nothing but that. */
export function SignIn() {
  const [program] = useState(() => programIn(named()))
  useEffect(() => {
    // Another address that names a program, or no longer: begun anew, so that what is shown is what is done.
    const read = () => (program || programIn(named())) && window.location.reload()
    window.addEventListener('hashchange', read)
    return () => window.removeEventListener('hashchange', read)
  }, [program])
  return program ? <LetIn program={program} /> : <WaysIn />
}

/**
 * The ways in, one step at a time. No device is asked for before a press on a button, so no address
 * and no other page can begin a sign-in.
 */
function WaysIn() {
  const [at, setAt] = useState<At>('start')
  const [org, setOrg] = useState(named)
  const [kind, setKind] = useState<Account['kind']>('super_admin')
  const [providers, setProviders] = useState<Provider[]>([])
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
  const of = { org, kind }
  const account = () => go('account')
  const start = () => go('start')
  return (
    <Shell>
      {at === 'start' && (
        <Start
          key={org}
          org={org}
          first={!moved}
          onGo={(next, name, kind = 'super_admin') => {
            setOrg(name)
            setKind(kind)
            go(next)
          }}
          onProviders={setProviders}
        />
      )}
      {at === 'company' && <Company org={org} providers={providers} onBack={start} />}
      {at === 'account' && (
        <WithPasskey
          of={of}
          onCode={() => go('code')}
          onAnother={() => go('another')}
          onBack={start}
        />
      )}
      {at === 'code' && (
        <NewPasskey
          by="code"
          of={of}
          onSignIn={account}
          onBack={kind === 'user' ? account : start}
        />
      )}
      {at === 'another' && <NewPasskey by="passkey" of={of} onSignIn={account} onBack={account} />}
    </Shell>
  )
}

function Start({
  org,
  first,
  onGo,
  onProviders,
}: {
  org: string
  first: boolean
  onGo: (next: At, org: string, kind?: Account['kind']) => void
  onProviders: (found: Provider[]) => void
}) {
  const { field, withName } = useOrganization(org)
  const { run, busy, wait, problem } = useTask()
  const company = (name: string) =>
    run(async (waits) => {
      onProviders(await providersOf(name, waits))
      onGo('company', name)
    })
  return (
    <>
      <Title first={first}>{text.title}</Title>
      {problem && <Trouble>{strings.sso.problem(problem, org)}</Trouble>}
      <Asks onSubmit={() => withName((name) => void company(name))}>
        {field}
        <Press busy={busy}>{text.company}</Press>
      </Asks>
      <Going busy={busy} wait={wait} doing={strings.asking} />
      <Press look="other" onPress={() => withName((name) => onGo('account', name, 'user'))}>
        {text.user}
      </Press>
      <Press look="other" onPress={() => withName((name) => onGo('account', name))}>
        {text.super_admin}
      </Press>
      <Press look="other" onPress={() => withName((name) => onGo('code', name))}>
        {text.code}
      </Press>
    </>
  )
}

function WithPasskey({
  of,
  onCode,
  onAnother,
  onBack,
}: {
  of: Account
  onCode: () => void
  onAnother: () => void
  onBack: () => void
}) {
  const { run, busy, wait, device, problem } = useTask()
  const words = text.accounts[of.kind]
  const start = () =>
    run(async (waits) => {
      await signIn(of, waits)
      window.location.assign(applicationOf(of.org))
    })
  return (
    <>
      <Title>{words.title(of.org)}</Title>
      <Words>{words.text}</Words>
      {problem && <Trouble>{problemOf(of, problem)}</Trouble>}
      <Press busy={busy} onPress={start}>
        {text.withPasskey}
      </Press>
      <Going busy={busy} wait={wait} doing={device ? text.waiting : strings.asking} />
      {of.kind === 'user' && (
        <Press look="plain" onPress={onCode}>
          {text.userCode}
        </Press>
      )}
      <Press look="plain" onPress={onAnother}>
        {text.another}
      </Press>
      <Press look="plain" onPress={onBack}>
        {strings.back}
      </Press>
    </>
  )
}

/** Says what is let in before a device is asked: the device's own window names this site alone. */
function LetIn({ program }: { program: Program }) {
  const { run, busy, wait, device, problem } = useTask()
  const { org, kind } = program
  const words = text.accounts[kind]
  const start = () =>
    run(async (waits) => {
      handOver(program, await signInProgram(program, waits))
    })
  return (
    <Shell>
      <Title first>{text.program(org)}</Title>
      <Words>{words.programText(org)}</Words>
      <Words>{words.programClose}</Words>
      {problem && <Trouble>{problemOf(program, problem)}</Trouble>}
      <Press busy={busy} onPress={start}>
        {text.programLetIn}
      </Press>
      <Going busy={busy} wait={wait} doing={device ? text.waiting : strings.asking} />
    </Shell>
  )
}
