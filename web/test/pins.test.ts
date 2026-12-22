// @vitest-environment node
import { readFileSync } from 'node:fs'
import { expect, test } from 'vitest'

const read = (file: string) => readFileSync(file, 'utf8')
const manifest = JSON.parse(read('package.json'))

// The whole file, so that no setting that takes one of these back can be added beside them.
test("pnpm's settings are exactly these", () => {
  const settings = read('pnpm-workspace.yaml')
    .split('\n')
    .filter((line) => line && !line.startsWith('#'))
  expect(settings).toEqual([
    'allowBuilds: {}',
    'strictDepBuilds: true',
    'minimumReleaseAge: 1440',
    'minimumReleaseAgeStrict: true',
    'blockExoticSubdeps: true',
    'saveExact: true',
    'engineStrict: true',
  ])
})

test('pnpm is named with its hash, and Node by one version', () => {
  expect(manifest.packageManager).toMatch(/^pnpm@\d+\.\d+\.\d+\+sha512\.[0-9a-f]{128}$/)
  expect(manifest.packageManager).toContain(`pnpm@${manifest.engines.pnpm}+`)
  expect(manifest.engines.node).toBe(read('.nvmrc').trim())
})

test('every direct dependency has an exact version', () => {
  const versions = Object.values({ ...manifest.dependencies, ...manifest.devDependencies })
  expect(versions.length).toBeGreaterThan(0)
  for (const version of versions) expect(version).toMatch(/^\d+\.\d+\.\d+$/)
})
