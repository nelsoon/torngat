// @vitest-environment node
import { ESLint } from 'eslint'
import { expect, test, vi } from 'vitest'

const eslint = new ESLint()
// The first call loads ESLint and its configuration: seconds on a busy machine.
vi.setConfig({ testTimeout: 60_000 })

async function errors(code: string) {
  const [result] = await eslint.lintText(code, { filePath: 'src/probe.tsx' })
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
  ['a disabling comment', '// eslint-disable-next-line\neval("1")', 'no-eval'],
]

test.each(refused)('%s is an error', async (_name, code, rule) => {
  expect(await errors(code)).toContain(rule)
})

test('plain text rendering passes', async () => {
  expect(await errors('export const a = (name: string) => <p className="x">{name}</p>')).toEqual([])
})
