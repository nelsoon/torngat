import { useEffect, useRef, useState } from 'react'

import { Problem, type Kind } from './problem'
import type { Waits } from './request'

/**
 * One thing at a time that a person asked for: whether it goes on, for how long it waits, and why the
 * last one did not end well. What is asked for meanwhile is not done. It ends when the page is left.
 */
export function useTask() {
  const running = useRef<AbortController | null>(null)
  const [busy, setBusy] = useState(false)
  const [wait, setWait] = useState(0)
  const [problem, setProblem] = useState<Kind | null>(null)
  useEffect(() => () => running.current?.abort(), [])

  const run = async (task: (waits: Waits) => Promise<void>, failed?: (kind: Kind) => void) => {
    if (running.current) return
    const own = new AbortController()
    running.current = own
    setProblem(null)
    setBusy(true)
    let failure: unknown
    try {
      await task({ signal: own.signal, onWait: setWait })
    } catch (error) {
      failure = error
    }
    // The page was left.
    if (own.signal.aborted) return
    running.current = null
    setWait(0)
    setBusy(false)
    if (failure === undefined) return
    const kind = failure instanceof Problem ? failure.kind : 'failed'
    setProblem(kind)
    failed?.(kind)
  }
  return { run, busy, wait, problem }
}
