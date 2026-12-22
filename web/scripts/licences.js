// The licence allow-list of everything web/ installs. Reads `pnpm licenses list --json` on stdin
// and fails on any other licence, but for the packages in ../licence-exceptions.json. A licence
// more here, or an entry there, is the owner's decision.
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const allowed = new Set(['MIT', 'Apache-2.0', 'ISC', 'BSD-2-Clause', 'BSD-3-Clause', '0BSD'])

// `A`, `A OR B`, `A AND B` and longer, in one pair of parentheses or none. AND binds tighter.
const id = '(?!(?:AND|OR|WITH)\\b)[A-Za-z0-9.+-]+'
const flat = `${id}(?: (?:AND|OR) ${id})*`
const expressionForm = new RegExp(`^(?:(${flat})|\\((${flat})\\))$`)

/**
 * Whether the allow-list satisfies an SPDX expression. Any other form is refused, not guessed.
 * @param {string} expression
 */
function isAllowed(expression) {
  const form = expressionForm.exec(expression)
  const choices = form?.[1] ?? form?.[2]
  if (!choices) return false
  return choices
    .split(' OR ')
    .some((choice) => choice.split(' AND ').every((licence) => allowed.has(licence)))
}

/**
 * The names of the packages in a pnpm lock file, those of other platforms included.
 * @param {string} lock
 */
export function lockedNames(lock) {
  const packages = lock.split(/^packages:$/m)[1]?.split(/^snapshots:$/m)[0] ?? ''
  return new Set([...packages.matchAll(/^ {2}'?(@?[^@'\s]+)@/gm)].map((match) => match[1]))
}

/**
 * What is wrong, one line each: a package whose licence is neither on the list nor excepted for
 * that package, and an exception that is not complete or that nothing needs. pnpm lists only what
 * is installed, so an excepted package of another platform counts as needed while it is locked.
 * @param {Record<string, { name: string, versions: string[] }[]>} list
 * @param {{ name: string, licence: string, reason: string }[]} exceptions
 * @param {Set<string | undefined>} locked
 */
export function problems(list, exceptions, locked) {
  const installed = Object.entries(list).flatMap(([licence, packages]) =>
    packages.map(({ name, versions }) => ({ name, versions, licence })),
  )
  const outside = installed.filter(({ licence }) => !isAllowed(licence))
  /** @param {{ name: string, licence: string }} a */
  const sameAs = (a) => (/** @type {{ name: string, licence: string }} */ b) =>
    a.name === b.name && a.licence === b.licence
  /** @param {{ name: string, licence: string }} e */
  const needed = (e) =>
    outside.some(sameAs(e)) || (locked.has(e.name) && !installed.some((p) => p.name === e.name))
  return [
    ...exceptions
      .filter((e) => !e.name || !e.licence || !e.reason?.trim())
      .map((e) => `exception without a name, a licence or a reason: ${JSON.stringify(e)}`),
    ...outside
      .filter((p) => !exceptions.some(sameAs(p)))
      .map((p) => `not on the allow-list: ${p.name}@${p.versions.join(',')} (${p.licence})`),
    ...exceptions
      .filter((e) => !needed(e))
      .map((e) => `exception no longer needed: ${e.name} (${e.licence})`),
  ]
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  /** @param {string} file */
  const read = (file) => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8')
  const list = JSON.parse(readFileSync(0, 'utf8'))
  const bad = Object.keys(list).length
    ? problems(
        list,
        JSON.parse(read('licence-exceptions.json')),
        lockedNames(read('pnpm-lock.yaml')),
      )
    : ['the list is empty']
  if (bad.length) {
    console.error(`licences:\n  ${bad.join('\n  ')}`)
    process.exit(1)
  }
  console.log('licences: ok')
}
