// The licence allow-list of everything web/ installs. Reads `pnpm licenses list --json` on stdin
// and fails on any other licence. Adding one is the owner's decision.
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const allowed = new Set(['MIT', 'Apache-2.0', 'ISC', 'BSD-2-Clause', 'BSD-3-Clause', '0BSD'])

/**
 * An SPDX expression of one level: `A`, `A OR B`, `A AND B`, in parentheses or not.
 * @param {string} expression
 */
function isAllowed(expression) {
  return expression
    .replace(/^\((.*)\)$/, '$1')
    .split(' OR ')
    .some((choice) => choice.split(' AND ').every((id) => allowed.has(id)))
}

/**
 * `name@versions (licence)` for each package whose licence is not on the list.
 * @param {Record<string, { name: string, versions: string[] }[]>} list
 */
export function refused(list) {
  return Object.entries(list)
    .filter(([licence]) => !isAllowed(licence))
    .flatMap(([licence, packages]) =>
      packages.map((p) => `${p.name}@${p.versions.join(',')} (${licence})`),
    )
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const list = JSON.parse(readFileSync(0, 'utf8'))
  const bad = refused(list)
  if (Object.keys(list).length === 0) {
    console.error('licences: the list is empty')
    process.exit(1)
  }
  if (bad.length) {
    console.error(`licences: not on the allow-list:\n  ${bad.join('\n  ')}`)
    process.exit(1)
  }
  console.log('licences: ok')
}
