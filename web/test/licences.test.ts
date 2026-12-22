// @vitest-environment node
import { spawnSync } from 'node:child_process'
import { expect, test } from 'vitest'

import { lockedNames, problems } from '../scripts/licences.js'

const list = (licence: string, ...names: string[]) => ({
  [licence]: (names.length ? names : ['x']).map((name) => ({ name, versions: ['1.0.0'] })),
})
const exception = { name: 'x', licence: 'MPL-2.0', reason: 'build only' }
const locked = new Set(['x', 'y'])

test.each([
  'MIT',
  'Apache-2.0',
  'ISC',
  'BSD-2-Clause',
  'BSD-3-Clause',
  '0BSD',
  '(MPL-2.0 OR MIT)',
  'MIT AND ISC',
  'GPL-3.0 AND MIT OR ISC',
])('%s is allowed', (licence) => {
  expect(problems(list(licence), [], locked)).toEqual([])
})

test.each([
  'MPL-2.0',
  'CC-BY-4.0',
  'GPL-3.0',
  'BSD-4-Clause',
  'MIT AND MPL-2.0',
  'Unknown',
  'GPL-3.0 OR MIT AND MPL-2.0',
  // Forms that are not read: refused, whatever they would mean.
  '(MIT OR X) AND (GPL-3.0 OR Y)',
  '(MIT OR X) AND GPL-3.0',
  '((MIT))',
  '(MIT',
  'MIT OR ',
  'MIT OR OR',
  'MIT or ISC',
  'MIT WITH Classpath-exception-2.0',
  '',
])('"%s" is refused', (licence) => {
  expect(problems(list(licence), [], locked)).toEqual([
    `not on the allow-list: x@1.0.0 (${licence})`,
  ])
})

test('an exception holds for its package and licence together', () => {
  expect(problems(list('MPL-2.0'), [exception], locked)).toEqual([])
  expect(problems(list('MPL-2.0', 'x', 'y'), [exception], locked)).toEqual([
    'not on the allow-list: y@1.0.0 (MPL-2.0)',
  ])
  expect(problems(list('GPL-3.0'), [exception], locked)).toEqual([
    'not on the allow-list: x@1.0.0 (GPL-3.0)',
    'exception no longer needed: x (MPL-2.0)',
  ])
})

test('an exception that nothing needs is refused', () => {
  const unneeded = ['exception no longer needed: x (MPL-2.0)']
  expect(problems(list('MIT', 'y'), [exception], new Set(['y']))).toEqual(unneeded)
  expect(problems(list('MIT'), [exception], locked)).toEqual(unneeded)
})

test('an exception for a locked package of another platform stays', () => {
  expect(problems(list('MIT', 'y'), [exception], locked)).toEqual([])
})

test('an exception without a reason is refused', () => {
  expect(problems(list('MPL-2.0'), [{ ...exception, reason: ' ' }], locked)).toEqual([
    expect.stringContaining('exception without a name, a licence or a reason'),
  ])
})

test('the locked names are those of the packages section', () => {
  const lock =
    "importers:\n  .:\npackages:\n\n  '@a/b@1.0.0':\n    engines: {}\n  c-d@2.0.0:\nsnapshots:\n  e@1.0.0: {}\n"
  expect(lockedNames(lock)).toEqual(new Set(['@a/b', 'c-d']))
})

test.each(['MPL-2.0', 'BlueOak-1.0.0', 'Unlicense'])(
  'the script refuses another package with %s',
  (licence) => {
    const run = spawnSync('node', ['scripts/licences.js'], {
      input: JSON.stringify(list(licence, 'no-such-package')),
      encoding: 'utf8',
    })
    expect(run.stderr).toContain(`not on the allow-list: no-such-package@1.0.0 (${licence})`)
    expect(run.status).toBe(1)
  },
)

test('the script fails on an empty list', () => {
  expect(spawnSync('node', ['scripts/licences.js'], { input: '{}' }).status).toBe(1)
})
