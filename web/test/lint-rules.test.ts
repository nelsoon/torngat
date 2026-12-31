// @vitest-environment node
import { readFileSync } from 'node:fs'

import { ESLint } from 'eslint'
import { expect, test, vi } from 'vitest'

const eslint = new ESLint()
// The first call loads ESLint and its configuration: seconds on a busy machine.
vi.setConfig({ testTimeout: 60_000 })

async function errors(code: string, filePath = 'src/probe.tsx') {
  const [result] = await eslint.lintText(code, { filePath })
  return (result?.messages ?? []).filter((m) => m.severity === 2).map((m) => m.ruleId)
}

const refused: [string, string, string][] = [
  [
    'raw HTML prop',
    'export const a = <div dangerouslySetInnerHTML={{ __html: "x" }} />',
    'no-restricted-syntax',
  ],
  [
    'raw HTML in a spread',
    'export const a = { dangerouslySetInnerHTML: { __html: "x" } }',
    'no-restricted-syntax',
  ],
  ['innerHTML', 'document.body.innerHTML = "x"', 'no-restricted-syntax'],
  ['computed innerHTML', 'document.body["innerHTML"] = "x"', 'no-restricted-syntax'],
  [
    'insertAdjacentHTML',
    'document.body.insertAdjacentHTML("beforeend", "x")',
    'no-restricted-syntax',
  ],
  ['document.write', 'document.write("x")', 'no-restricted-syntax'],
  ['localStorage', 'localStorage.setItem("a", "b")', 'no-restricted-syntax'],
  ['window.sessionStorage', 'window.sessionStorage.clear()', 'no-restricted-syntax'],
  ['indexedDB by name', 'export const a = window["indexedDB"]', 'no-restricted-syntax'],
  ['style attribute', 'export const a = <div style={{ color: "red" }} />', 'no-restricted-syntax'],
  ['style element', 'export const a = <style>{"a {}"}</style>', 'no-restricted-syntax'],
  ['script element', 'export const a = <script>{"1"}</script>', 'no-restricted-syntax'],
  ['created script', 'document.createElement("script")', 'no-restricted-syntax'],
  [
    'set style attribute',
    'document.body.setAttribute("style", "color: red")',
    'no-restricted-syntax',
  ],
  ['third-party URL', 'export const a = "https://cdn.example.com/x.js"', 'no-restricted-syntax'],
  [
    'protocol-relative URL',
    'export const a = <img src="//example.com/x.png" alt="" />',
    'no-restricted-syntax',
  ],
  [
    'URL in a template',
    'export const a = (p: string) => `wss://example.com/${p}`',
    'no-restricted-syntax',
  ],
  ['eval', 'eval("1")', 'no-eval'],
  ['window.eval', 'window.eval("1")', 'no-eval'],
  ['string timer', 'setTimeout("x()", 1)', 'no-implied-eval'],
  ['new Function', 'export const a = new Function("return 1")', 'no-new-func'],
  ['javascript: URL', 'export const a = "javascript:void 0"', 'no-script-url'],
  [
    'computed raw HTML prop',
    'export const a = { ["dangerouslySetInnerHTML"]: { __html: "x" } }',
    'no-restricted-syntax',
  ],
  [
    'assigned innerHTML',
    'Object.assign(document.body, { innerHTML: "x" })',
    'no-restricted-syntax',
  ],
  ['innerHTML in a template', 'document.body[`innerHTML`] = "x"', 'no-restricted-syntax'],
  ['setHTMLUnsafe', 'document.body.setHTMLUnsafe("x")', 'no-restricted-syntax'],
  ['srcDoc', 'export const a = <iframe title="x" srcDoc="x" />', 'no-restricted-syntax'],
  ['window.document.write', 'window.document.write("x")', 'no-restricted-syntax'],
  ['computed document.write', 'document["write"]("x")', 'no-restricted-syntax'],
  ['computed document', 'window["document"].writeln("x")', 'no-restricted-syntax'],
  ['document.cookie', 'document.cookie = "a=b"', 'no-restricted-syntax'],
  ['cookieStore', 'void cookieStore.set("a", "b")', 'no-restricted-syntax'],
  ['caches', 'void caches.open("a")', 'no-restricted-syntax'],
  ['storage taken apart', 'export const { localStorage: a } = window', 'no-restricted-syntax'],
  ['service worker', 'void navigator.serviceWorker.register("/x.js")', 'no-restricted-syntax'],
  ['origin private file system', 'void navigator.storage.getDirectory()', 'no-restricted-syntax'],
  ['set event attribute', 'document.body.setAttribute("onclick", "x()")', 'no-restricted-syntax'],
  ['URL as JSX text', 'export const a = <p>https://example.com</p>', 'no-restricted-syntax'],
  ['indirect eval', '(0, eval)("1")', 'no-restricted-syntax'],
  ['eval under another name', 'export const a = eval', 'no-restricted-syntax'],
  ['globalThis.eval', 'globalThis.eval("1")', 'no-restricted-syntax'],
  ['window.Function', 'export const a = new window.Function("return 1")', 'no-restricted-syntax'],
  ['import.meta.glob', 'export const a = import.meta.glob("../test/*")', 'no-restricted-syntax'],
  ['import of a test file', 'import "./App.test"', 'torngat/shipped-imports'],
  ['import of a spec file', 'import "./a.spec.ts?raw"', 'torngat/shipped-imports'],
  [
    'import from outside src/',
    'import { securityHeaders } from "../headers.js"\nexport const a = securityHeaders',
    'torngat/shipped-imports',
  ],
  ['export from outside src/', 'export * from "./../test/helper"', 'torngat/shipped-imports'],
  [
    'named export from outside src/',
    'export { a } from "../test/helper"',
    'torngat/shipped-imports',
  ],
  ['import from the root of web/', 'import "/test/helper.ts"', 'torngat/shipped-imports'],
  ['dynamic import from outside src/', 'void import("../test/helper")', 'torngat/shipped-imports'],
  [
    'dynamic import of a variable',
    'export const a = (p: string) => import(p)',
    'torngat/shipped-imports',
  ],
  ['import of a development dependency', 'import "happy-dom"', 'torngat/shipped-imports'],
  ['import through a dependency', 'import "react/../happy-dom"', 'torngat/shipped-imports'],
  ['import with a dot segment', 'import "react/./../happy-dom/.."', 'torngat/shipped-imports'],
  ['a disabling comment', '// eslint-disable-next-line\neval("1")', 'no-eval'],
]

test.each(refused)('%s is an error', async (_name, code, rule) => {
  expect(await errors(code)).toContain(rule)
})

test('plain text rendering passes', async () => {
  expect(await errors('export const a = (name: string) => <p className="x">{name}</p>')).toEqual([])
})

test('imports of src/ and of runtime dependencies pass', async () => {
  const code =
    'export * from "./strings"\nexport * from "../App"\nexport { createRoot } from "react-dom/client"'
  expect(await errors(code, 'src/pages/probe.ts')).toEqual([])
})

test('a name in a type passes', async () => {
  expect(await errors('export type A = Omit<{ style: string }, "style">')).toEqual([])
})

test.each(['js', 'jsx', 'mjs', 'cjs', 'ts', 'tsx', 'mts', 'cts'])(
  'the rules bind a .%s file at any depth',
  async (extension) => {
    const found = await errors('localStorage.clear()', `src/a/b/probe.${extension}`)
    expect(found).toContain('no-restricted-syntax')
  },
)

test('one file keeps something, for its tab alone', async () => {
  const code = 'window.sessionStorage.clear()'
  expect(await errors(code, 'src/shared/journey.ts')).toEqual([])
  for (const path of ['src/journey.ts', 'src/sso/journey.ts', 'src/shared/request.ts']) {
    expect(await errors(code, path), path).toEqual(['no-restricted-syntax'])
  }
  for (const other of [
    'window.localStorage.clear()',
    'document.cookie = "a=b"',
    'document.body.innerHTML = "x"',
    'export const a = "https://cdn.example.com/x.js"',
  ]) {
    expect(await errors(other, 'src/shared/journey.ts'), other).toEqual(['no-restricted-syntax'])
  }
})

test('one file names this computer, and no other', async () => {
  const code = 'export const a = (port: number) => `http://127.0.0.1:${port}/`'
  expect(await errors(code, 'src/sign-in/program.ts')).toEqual([])
  for (const path of ['src/program.ts', 'src/sso/program.ts', 'src/sign-in/accountPasskeys.ts']) {
    expect(await errors(code, path), path).toEqual(['no-restricted-syntax'])
  }
  for (const other of [
    'export const a = (host: string) => `http://${host}:4000/`',
    'export const a = (path: string) => `http://127.0.0.1:4000/${path}`',
    'export const a = "http://127.0.0.1:@example.com/"',
    'export const a = "https://127.0.0.1:"',
    'export const a = "//example.com/x.js"',
    'window.sessionStorage.clear()',
  ]) {
    expect(await errors(other, 'src/sign-in/program.ts'), other).toEqual(['no-restricted-syntax'])
  }
})

test('the page loads one script, of src/', () => {
  const scripts = readFileSync('index.html', 'utf8').match(/<script[^>]*>/g)
  expect(scripts).toEqual(['<script type="module" src="/src/main.tsx">'])
})

test.each(['sign-in', 'sso'])('the page %s.html loads one script, of src/', (page) => {
  const scripts = readFileSync(`${page}.html`, 'utf8').match(/<script[^>]*>/g)
  expect(scripts).toEqual([`<script type="module" src="/src/${page}/main.tsx">`])
})
