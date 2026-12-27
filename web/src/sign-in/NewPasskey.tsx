import { useState } from 'react'

import { Asks, Field, Going, Press, Title, Trouble, Words } from '../shared/parts'
import type { Kind } from '../shared/problem'
import { useTask } from '../shared/useTask'
import { strings } from '../strings'
import { beginWithCode, beginWithPasskey, confirm, enrol } from './emergency'
import type { Challenge, Enrolment } from './passkey'

const text = strings.signIn

/** An emergency account's code, as the API writes one. */
const isCode = (code: string) => /^torngate1\.[0-9a-f]{16}\.[0-9a-f]{64}$/.test(code)

const lost: Kind[] = ['over', 'refused', 'frozen', 'inUse']
/** What does not say whether the request was carried out. */
const unclear: Kind[] = ['unreachable', 'failed', 'busy']

type Step =
  | { at: 'form' }
  /** With a passkey the next device is another, so its touch follows a press of its own. */
  | { at: 'new'; begun: Enrolment }
  | { at: 'confirm'; asks: Challenge }
  | { at: 'done' }

/** Gives the emergency account a passkey: its only one by a code, or one more by one that it has. */
export function NewPasskey({
  by,
  org,
  onSignIn,
  onBack,
}: {
  by: 'code' | 'passkey'
  org: string
  onSignIn: () => void
  onBack: () => void
}) {
  const [step, setStep] = useState<Step>({ at: 'form' })
  const [code, setCode] = useState('')
  const [name, setName] = useState('')
  const [sent, setSent] = useState(false)
  // Whether a last request may have been carried out all the same.
  const [maybeDone, setMaybeDone] = useState(false)
  const { run, busy, wait, problem } = useTask()

  const withCode = by === 'code'
  const own = withCode ? code.trim() : undefined
  const called = name.trim()
  const isNamed = called.length > 0 && [...called].length <= 64

  /** Where what was begun is lost, only the person's own words are kept. */
  const again = (kind: Kind) => {
    if (lost.includes(kind)) setStep({ at: 'form' })
  }
  const begin = () => {
    setSent(true)
    if (!isNamed || (own !== undefined && !isCode(own))) return
    setMaybeDone(false)
    void run(async (waits) => {
      if (own === undefined) {
        setStep({ at: 'new', begun: await beginWithPasskey(org, waits) })
        return
      }
      const begun = await beginWithCode(org, own, waits)
      setStep({ at: 'confirm', asks: await enrol(org, begun, own, waits) })
    }, again)
  }
  const make = (begun: Enrolment) =>
    run(async (waits) => {
      setStep({ at: 'confirm', asks: await enrol(org, begun, undefined, waits) })
    }, again)
  const finish = (asks: Challenge) =>
    run(
      async (waits) => {
        await confirm(org, asks, called, own, waits)
        setCode('')
        setStep({ at: 'done' })
      },
      (kind) => {
        if (unclear.includes(kind)) setMaybeDone(true)
        again(kind)
      },
    )

  const words = withCode ? text.codeProblems : text.addProblems
  const trouble = problem && (
    <Trouble>
      {{ ...strings.problems, ...words }[problem](org)}
      {maybeDone && ` ${text.maybeDone}`}
    </Trouble>
  )
  const going = <Going busy={busy} wait={wait} doing={text.waiting} />
  const back = (
    <Press look="plain" onPress={onBack}>
      {strings.back}
    </Press>
  )

  if (step.at === 'done') {
    return (
      <>
        <Title>{text.doneTitle}</Title>
        <Words>{text.doneText(called, org)}</Words>
        <Words>{text.doneMore}</Words>
        <Press onPress={onSignIn}>{text.signInNow}</Press>
      </>
    )
  }
  if (step.at === 'new') {
    return (
      <>
        <Title key="new">{text.newTitle}</Title>
        <Words>{text.newText}</Words>
        {trouble}
        <Press busy={busy} onPress={() => void make(step.begun)}>
          {text.makeIt}
        </Press>
        {going}
        {back}
      </>
    )
  }
  if (step.at === 'confirm') {
    return (
      <>
        <Title key="confirm">{text.confirmTitle}</Title>
        <Words>{text.confirmText}</Words>
        {trouble}
        <Press busy={busy} onPress={() => void finish(step.asks)}>
          {text.confirmIt}
        </Press>
        {going}
        {back}
      </>
    )
  }
  return (
    <>
      <Title key="form">{withCode ? text.codeTitle(org) : text.addTitle(org)}</Title>
      <Words>{withCode ? text.codeText : text.addText}</Words>
      {trouble}
      <Asks onSubmit={begin}>
        {withCode && (
          <Field
            label={text.codeLabel}
            hint={text.codeHint}
            value={code}
            onChange={setCode}
            wrong={sent && !isCode(code.trim()) && text.noCode}
          />
        )}
        <Field
          label={text.nameLabel}
          hint={text.nameHint}
          value={name}
          onChange={setName}
          wrong={sent && !isNamed && text.noPasskeyName}
        />
        <Press busy={busy}>{withCode ? text.makeIt : text.showOld}</Press>
      </Asks>
      {going}
      {back}
    </>
  )
}
