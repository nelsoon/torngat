import { useEffect, useState } from 'react'
import { ToggleButton } from 'react-aria-components'

import { strings } from './strings'

export function App() {
  // Not remembered: nothing is written to the browser's storage.
  const [dark, setDark] = useState(() => window.matchMedia('(prefers-color-scheme: dark)').matches)
  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark)
  }, [dark])

  return (
    <main className="flex min-h-screen flex-col items-center justify-center gap-4 bg-white text-neutral-900 dark:bg-neutral-950 dark:text-neutral-100">
      <h1 className="text-3xl font-semibold">{strings.product}</h1>
      <ToggleButton
        isSelected={dark}
        onChange={setDark}
        className="rounded border border-neutral-500 px-3 py-1 data-focus-visible:outline-2 data-selected:bg-neutral-800 data-selected:text-neutral-100"
      >
        {strings.darkTheme}
      </ToggleButton>
    </main>
  )
}
