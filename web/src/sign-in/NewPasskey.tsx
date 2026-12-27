import { useEffect, useState } from 'react'
import { flushSync } from 'react-dom'

import { Asks, Field, Going, Press, Title, Trouble, Words } from '../shared/parts'
import { ofTheDevice, type Kind } from '../shared/problem'
import type { Waits } from '../shared/request'
import { useTask } from '../shared/useTask'
import { strings } from '../strings'
import { beginWithCode, beginWithPasskey, confirm, enrol, showNew, type New } from './emergency'
import type { Enrolment, Until } from './passkey'

const text = strings.signIn

/** An emergency account's code, as the API writes one. */
const isCode = (code: string) => /^torngate1\.[0-9a-f]{16}\.[0-9a-f]{64}$/.test(code)

/** What the API refuses in a name (`is_hidden`): nobody sees it on a screen. */
const hidden =
  /\u034F|[\p{Cc}\u00AD\u061C\u115F\u1160\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\u3164\uFEFF\uFFF9-\uFFFB\u{E0000}-\u{E007F}]/u
const isPasskeyName = (name: string) => name !== '' && [...name].length <= 64 && !hidden.test(name)

type Step =
  | { at: 'form' }
  /** With a passkey the next device is another, so its touch follows a press of its own. */
  | { at: 'new'; begun: Until<Enrolment> }
  | { at: 'confirm'; made: New }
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
  /** What was asked for last, for the words of a failure. */
  const [act, setAct] = useState<'begin' | 'enrol' | 'confirm'>('begin')
  /** Whether the last request was sent, and not refused for its form. */
  const [maybeDone, setMaybeDone] = useState(false)
  const { run, busy, wait, device, problem } = useTask()

  const own = by === 'code' ? code.trim() : undefined
  const called = name.trim()

  // A browser can keep a page that was left, and show it again as it was.
  useEffect(() => {
    const forget = () =>
      flushSync(() => {
        setCode('')
        setStep((step) => (step.at === 'done' ? step : { at: 'form' }))
      })
    window.addEventListener('pagehide', forget)
    return () => window.removeEventListener('pagehide', forget)
  }, [])

  /** A request with a device's answer in it is sent once, so what was begun is lost with it. */
  const again = (kind: Kind) => {
    if (!ofTheDevice(kind)) setStep({ at: 'form' })
  }
  const enrolled = async (begun: Until<Enrolment>, waits: Waits) => {
    setAct('enrol')
    setStep({ at: 'confirm', made: await enrol(org, begun, own, waits) })
  }
  const begin = () => {
    setSent(true)
    if (!isPasskeyName(called) || (own !== undefined && !isCode(own))) return
    setAct('begin')
    void run(async (waits) => {
      if (own === undefined) setStep({ at: 'new', begun: await beginWithPasskey(org, waits) })
      else await enrolled(await beginWithCode(org, own, waits), waits)
    }, again)
  }
  const make = (begun: Until<Enrolment>) => run((waits) => enrolled(begun, waits), again)
  const finish = (made: New) => {
    setAct('confirm')
    void run(
      async (waits) => {
        const answer = await showNew(made, waits)
        setMaybeDone(true)
        await confirm(org, answer, called, own, waits)
        setCode('')
        setStep({ at: 'done' })
      },
      (kind) => {
        if (kind === 'invalid') setMaybeDone(false)
        again(kind)
      },
    )
  }

  const words = (kind: Kind) => {
    if (kind === 'over') return text.over[act === 'begin' && own !== undefined ? 'code' : act]
    if (kind === 'refused' && own !== undefined) return text.codeRefused
    return strings.problems[kind](org)
  }
  const trouble = problem && (
    <Trouble>
      {words(problem)}
      {maybeDone && !ofTheDevice(problem) && ` ${text.maybeDone}`}
    </Trouble>
  )
  const going = <Going busy={busy} wait={wait} doing={device ? text.waiting : strings.asking} />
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
        <Press busy={busy} onPress={() => finish(step.made)}>
          {text.confirmIt}
        </Press>
        {going}
        {back}
      </>
    )
  }
  return (
    <>
      <Title key="form">{own !== undefined ? text.codeTitle(org) : text.addTitle(org)}</Title>
      <Words>{own !== undefined ? text.codeText : text.addText}</Words>
      {trouble}
      <Asks onSubmit={begin}>
        {own !== undefined && (
          <Field
            label={text.codeLabel}
            hint={text.codeHint}
            value={code}
            onChange={setCode}
            wrong={sent && !isCode(own) && text.noCode}
          />
        )}
        <Field
          label={text.nameLabel}
          hint={text.nameHint}
          value={name}
          onChange={setName}
          wrong={sent && !isPasskeyName(called) && text.noPasskeyName}
        />
        <Press busy={busy}>{own !== undefined ? text.makeIt : text.showOld}</Press>
      </Asks>
      {going}
      {back}
    </>
  )
}
