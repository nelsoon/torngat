import { useEffect, useRef, useState, type ReactNode, type Ref } from 'react'
import {
  Button,
  FieldError,
  Form,
  Input,
  Label,
  Text,
  TextField,
  ToggleButton,
} from 'react-aria-components'

import { strings } from '../strings'
import { isName } from './config'

const ring = 'outline-offset-2 focus-visible:outline-2'
const quiet = 'text-neutral-700 dark:text-neutral-300'
const looks = {
  main: 'w-full rounded bg-neutral-900 px-4 py-2.5 text-center font-medium text-white hover:bg-neutral-700 dark:bg-neutral-100 dark:text-neutral-900 dark:hover:bg-neutral-300',
  other:
    'w-full rounded border border-neutral-500 px-4 py-2.5 font-medium hover:bg-neutral-100 dark:hover:bg-neutral-800',
  plain: 'self-start rounded underline underline-offset-4',
}

/** One column with one thing to do. */
export function Shell({ children }: { children: ReactNode }) {
  // Not remembered: nothing is written to the browser's storage.
  const [dark, setDark] = useState(() => window.matchMedia('(prefers-color-scheme: dark)').matches)
  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark)
  }, [dark])
  return (
    <div className="flex min-h-screen flex-col bg-white text-neutral-900 dark:bg-neutral-950 dark:text-neutral-100">
      <main className="mx-auto flex w-full max-w-md flex-1 flex-col gap-5 px-6 pt-12 pb-10 sm:pt-24">
        {children}
      </main>
      <footer className="mx-auto w-full max-w-md px-6 py-6">
        <ToggleButton
          isSelected={dark}
          onChange={setDark}
          className={`rounded border border-neutral-500 px-3 py-1 text-sm data-selected:bg-neutral-800 data-selected:text-neutral-100 ${ring}`}
        >
          {strings.darkTheme}
        </ToggleButton>
      </footer>
    </div>
  )
}

/** The heading of a step. One that takes the place of another gets the focus, so that it is read. */
export function Title({ first = false, children }: { first?: boolean; children: ReactNode }) {
  const heading = useRef<HTMLHeadingElement>(null)
  useEffect(() => {
    if (!first) heading.current?.focus()
  }, [first])
  return (
    <h1 ref={heading} tabIndex={-1} className="text-2xl font-semibold break-words outline-none">
      {children}
    </h1>
  )
}

export function Words({ children }: { children: ReactNode }) {
  return <p className={`break-words ${quiet}`}>{children}</p>
}

/** What went wrong and what to do: said aloud, and focused. */
export function Trouble({ children }: { children: ReactNode }) {
  const box = useRef<HTMLDivElement>(null)
  useEffect(() => box.current?.focus(), [])
  return (
    <div
      ref={box}
      role="alert"
      tabIndex={-1}
      className="rounded border border-l-4 border-red-700 px-4 py-3 outline-none dark:border-red-400"
    >
      {children}
    </div>
  )
}

/** What goes on, for who sees it and who hears it. There from the first, so that it is read. */
export function Going({ busy, wait, doing }: { busy: boolean; wait: number; doing: string }) {
  return (
    <p role="status" className={`min-h-6 ${quiet}`}>
      {busy && (wait > 0 ? strings.tryingAgain(wait) : doing)}
    </p>
  )
}

/** A button. Without `onPress` it sends the form that it is in. */
export function Press({
  look = 'main',
  busy = false,
  onPress,
  children,
}: {
  look?: keyof typeof looks
  busy?: boolean
  onPress?: () => void
  children: ReactNode
}) {
  return (
    <Button
      type={onPress ? 'button' : 'submit'}
      {...(onPress && { onPress })}
      // Not disabled, which would lose the focus: a press does nothing meanwhile (`useTask`).
      className={`${looks[look]} ${ring} ${busy ? 'cursor-progress opacity-70' : ''}`}
    >
      {children}
    </Button>
  )
}

export function Go({ to, children }: { to: string; children: ReactNode }) {
  return (
    <a href={to} className={`${looks.main} ${ring}`}>
      {children}
    </a>
  )
}

export function Field({
  label,
  hint,
  value,
  onChange,
  wrong,
  ref,
}: {
  label: string
  hint: string
  value: string
  onChange: (value: string) => void
  /** What is wrong with it, once the form was sent. */
  wrong: string | false
  ref?: Ref<HTMLInputElement>
}) {
  return (
    <TextField
      value={value}
      onChange={onChange}
      isInvalid={wrong !== false}
      validationBehavior="aria"
      autoComplete="off"
      autoCorrect="off"
      spellCheck="false"
      className="flex flex-col gap-1.5"
    >
      <Label className="font-medium">{label}</Label>
      <Text slot="description" className={`text-sm ${quiet}`}>
        {hint}
      </Text>
      <Input
        ref={ref}
        autoCapitalize="none"
        className={`rounded border border-neutral-500 bg-transparent px-3 py-2 data-invalid:border-red-700 dark:data-invalid:border-red-400 ${ring}`}
      />
      <FieldError className="text-red-700 dark:text-red-400">{wrong}</FieldError>
    </TextField>
  )
}

/** A form that is only this page's: the browser sends nothing of it. The first wrong field gets the focus. */
export function Asks({ onSubmit, children }: { onSubmit: () => void; children: ReactNode }) {
  const form = useRef<HTMLFormElement>(null)
  const [sent, setSent] = useState(0)
  useEffect(() => {
    if (sent) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus()
  }, [sent])
  return (
    <Form
      ref={form}
      className="flex flex-col gap-5"
      onSubmit={(event) => {
        event.preventDefault()
        setSent(sent + 1)
        onSubmit()
      }}
    >
      {children}
    </Form>
  )
}

/** The field for an organization's name. `withName` goes on with it, if it can be one. */
export function useOrganization(from = '') {
  const [org, setOrg] = useState(isName(from) ? from : '')
  const [asked, setAsked] = useState(false)
  const input = useRef<HTMLInputElement>(null)
  const name = org.trim()
  const field = (
    <Field
      label={strings.organization}
      hint={strings.organizationHint}
      value={org}
      onChange={setOrg}
      wrong={asked && !isName(name) && strings.noName}
      ref={input}
    />
  )
  const withName = (next: (org: string) => void) => {
    setAsked(true)
    if (isName(name)) next(name)
    else input.current?.focus()
  }
  return { field, withName }
}
