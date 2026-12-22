// @vitest-environment node
import { spawnSync } from 'node:child_process'
import { expect, test } from 'vitest'

import { refused } from '../scripts/licences.js'

const list = (licence: string) => ({ [licence]: [{ name: 'x', versions: ['1.0.0'] }] })

test.each(['MIT', 'Apache-2.0', 'ISC', 'BSD-2-Clause', 'BSD-3-Clause', '0BSD', '(MPL-2.0 OR MIT)'])(
  '%s is allowed',
  (licence) => {
    expect(refused(list(licence))).toEqual([])
  },
)

test.each(['MPL-2.0', 'CC-BY-4.0', 'GPL-3.0', 'BSD-4-Clause', 'MIT AND MPL-2.0', 'Unknown'])(
  '%s is refused',
  (licence) => {
    expect(refused(list(licence))).toEqual([`x@1.0.0 (${licence})`])
  },
)

test('the script fails on another licence and on an empty list', () => {
  const run = (input: object) =>
    spawnSync('node', ['scripts/licences.js'], { input: JSON.stringify(input) }).status
  expect(run(list('MIT'))).toBe(0)
  expect(run(list('MPL-2.0'))).toBe(1)
  expect(run({})).toBe(1)
})
