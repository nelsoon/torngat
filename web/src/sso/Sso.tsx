import { useEffect } from 'react'

import { applicationOf, isName } from '../shared/config'
import { pathOf, take } from '../shared/journey'
import { Go, Going, Shell, Title, Trouble, Words } from '../shared/parts'
import { Problem } from '../shared/problem'
import { useTask } from '../shared/useTask'
import { strings } from '../strings'
import { begin, finish } from './provider'

const text = strings.sso

/** What the page came with, taken out of the address bar and the storage before anything is shown. */
export function arrive() {
  const { pathname, search } = window.location
  const answer = new URLSearchParams(search)
  window.history.replaceState(null, '', pathname)
  let step
  try {
    step = take()
  } catch (blocked) {
    return { pathname, answer, step: null, blocked }
  }
  // An answer at the address of one provider is not of another, to which the person was sent.
  return { pathname, answer, step: step && pathOf(step) === pathname ? step : null }
}

/**
 * The way to an identity provider and back. It goes on by itself, because the person pressed the button
 * on the page before, and only then: that page left word of it, and an address alone begins nothing.
 */
export function Sso({ pathname, answer, step, blocked }: ReturnType<typeof arrive>) {
  const { run, busy, wait, problem } = useTask()
  useEffect(() => {
    void run(async (waits) => {
      if (blocked) throw blocked
      if (step?.at === 'chosen' && answer.size === 0) return begin(step, waits)
      if (step?.at !== 'sent') throw new Problem('notBegun')
      await finish(step, answer, waits)
      window.location.replace(applicationOf(step.org))
    })
    // Once: what it goes on with is gone after that.
  }, [])
  const named = pathname.split('/')[2] ?? ''
  const org = isName(named) ? named : ''
  return (
    <Shell>
      <Title first>{org ? text.title(org) : strings.signIn.title}</Title>
      {problem ? (
        <>
          <Trouble>{text.problem(problem, org)}</Trouble>
          {problem === 'provider' && (
            <Words>{text.toRegister(window.location.origin + pathname)}</Words>
          )}
          <Go to={`/#${org}`}>{text.beginAgain}</Go>
        </>
      ) : (
        <Going busy={busy} wait={wait} doing={text.going} />
      )}
    </Shell>
  )
}
