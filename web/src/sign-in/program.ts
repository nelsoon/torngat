import { isName } from '../shared/config'

/** A program on this computer that waits to be let in: `torngat login --emergency`. */
export interface Program {
  org: string
  port: number
  /** The hash of a secret that only the program has. */
  hash: string
}

/** What the address says of one, `acme/program/<port>/<hash>`: each part by its form, or nothing at all. */
export function programIn(fragment: string): Program | null {
  const [org = '', kind, port = '', hash = '', ...more] = fragment.split('/')
  const isPort = /^[1-9][0-9]{3,4}$/.test(port) && Number(port) >= 1024 && Number(port) <= 65535
  const isHash = /^[A-Za-z0-9_-]{43}$/.test(hash)
  if (kind !== 'program' || !isName(org) || !isPort || !isHash || more.length > 0) return null
  return { org, port: Number(port), hash }
}

/**
 * Hands `code` to the program. By a form, so it is in no address, and only ever to this computer: a
 * request of a script would have the browser ask the person about their network first.
 */
export function handOver({ port }: Program, code: string) {
  const form = document.createElement('form')
  form.method = 'post'
  form.action = `http://127.0.0.1:${port}/`
  const field = document.createElement('input')
  field.type = 'hidden'
  field.name = 'code'
  field.value = code
  form.append(field)
  document.body.append(form)
  form.submit()
  form.remove()
}
