import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import js from '@eslint/js'
import { defineConfig, globalIgnores } from 'eslint/config'
import tseslint from 'typescript-eslint'

/**
 * Refuses every place one of `selectors` matches, with `message`.
 * @param {string} message
 * @param {...string} selectors
 */
const ban = (message, ...selectors) => selectors.map((selector) => ({ selector, message }))

/**
 * Refuses the names that `pattern` lists wherever they stand: a variable, a property (also
 * computed, in an object that is spread or assigned, or taken apart), a JSX attribute.
 * @param {string} message
 * @param {string} pattern
 * @param {string} flags
 */
const banNames = (message, pattern, flags = '') => {
  const name = `/^(${pattern})$/${flags}`
  return ban(
    message,
    `Identifier[name=${name}]`,
    `JSXIdentifier[name=${name}]`,
    `:not(TSLiteralType) > Literal[value=${name}]`,
    `TemplateElement[value.cooked=${name}]`,
  )
}

const rawHtml =
  'dangerouslySetInnerHTML|innerHTML|outerHTML|insertAdjacentHTML|createContextualFragment|' +
  'srcdoc|setHTML|setHTMLUnsafe|parseHTMLUnsafe|parseFromString'
const storage = 'localStorage|indexedDB|caches|cookieStore|cookie|serviceWorker|getDirectory'
const documents = '/^(document|ownerDocument|contentDocument)$/'
const elsewhere = '/(https?|wss?):\\u002F\\u002F|^\\u002F\\u002F/i'
/** The same but for this computer, and a port that is filled in. */
const elsewhereOrHere =
  '/^(?!http:\\u002F\\u002F127\\.0\\.0\\.1:$)[^]*(https?|wss?):\\u002F\\u002F|^\\u002F\\u002F/i'

/**
 * What a shipped file does not have, `storage` the names of the browser's, `elsewhere` the addresses.
 * @param {string} storage
 * @param {string} elsewhere
 */
const banned = (storage, elsewhere) => [
  ...banNames('No raw HTML: render text as React children.', rawHtml, 'i'),
  ...ban(
    'No raw HTML: render text as React children.',
    // Not `write` on anything: a terminal and a stream have one.
    ...['object.name', 'object.property.name', 'object.property.value'].flatMap((object) =>
      ['name', 'value'].map(
        (key) => `MemberExpression[${object}=${documents}][property.${key}=/^write(ln)?$/]`,
      ),
    ),
  ),
  ...banNames('Nothing is kept in browser storage.', storage),
  ...banNames('No code from text.', 'eval|Function'),
  ...ban(
    'No inline script or style: the CSP refuses them. Use classes.',
    "JSXAttribute[name.name='style']",
    'JSXOpeningElement[name.name=/^(script|style)$/]',
    // The name given to createElement or setAttribute.
    ':not(TSLiteralType) > Literal[value=/^(script|style)$/i]',
    "CallExpression[callee.property.name='setAttribute'][arguments.0.value=/^on/i]",
  ),
  ...ban(
    'No import.meta: it reaches files by a path or a pattern. Import them.',
    "MetaProperty[meta.name='import']",
  ),
  ...ban(
    'No third-party origin: everything is served from the bundle and the API.',
    `Literal[value=${elsewhere}]`,
    `TemplateElement[value.raw=${elsewhere}]`,
    `JSXText[value=${elsewhere}]`,
  ),
]

const src = fileURLToPath(new URL('./src/', import.meta.url))
const runtime = Object.keys(
  JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8')).dependencies,
)

/**
 * Why a shipped file may not import `specifier`, or undefined when it may.
 * @param {string} file
 * @param {unknown} specifier
 */
function importRefused(file, specifier) {
  if (typeof specifier !== 'string') return 'Import a path that is written out.'
  if (/\.(test|spec)([.?]|$)/.test(specifier)) return 'A test file is not shipped.'
  const inside = /^\.\.?\//.test(specifier)
    ? resolve(dirname(file), specifier).startsWith(src)
    : // `react/../happy-dom` is not react.
      !/\/\.\.?([/?#]|$)/.test(specifier) &&
      runtime.some((name) => specifier === name || specifier.startsWith(`${name}/`))
  return inside ? undefined : 'Import files of src/ (by a relative path) or runtime dependencies.'
}

/** @type {import('eslint').Rule.RuleModule} */
const shippedImports = {
  create(context) {
    /** @param {Extract<import('eslint').Rule.Node, { source?: unknown }>} node */
    const check = ({ source }) => {
      if (!source) return
      const message = importRefused(
        context.filename,
        source.type === 'Literal' ? source.value : undefined,
      )
      if (message) context.report({ node: source, message })
    }
    return {
      ImportDeclaration: check,
      ExportNamedDeclaration: check,
      ExportAllDeclaration: check,
      ImportExpression: check,
    }
  },
}

export default defineConfig(
  globalIgnores(['dist', 'test-results']),
  // No comment switches a rule off: an exception is an edit to this file.
  { linterOptions: { noInlineConfig: true, reportUnusedDisableDirectives: 'error' } },
  js.configs.recommended,
  tseslint.configs.recommended,
  {
    files: ['scripts/**', '*.js'],
    languageOptions: { globals: { process: 'readonly', console: 'readonly', URL: 'readonly' } },
  },
  {
    // What is shipped to the browser: every script file of src/ but the tests, which no shipped
    // file may import. web/README.md says what these rules do not see.
    files: ['src/**/*.{js,jsx,mjs,cjs,ts,tsx,mts,cts}'],
    ignores: ['src/**/*.test.{ts,tsx}'],
    plugins: { torngat: { rules: { 'shipped-imports': shippedImports } } },
    // What `no-eval` and `no-implied-eval` need to know is the browser's.
    languageOptions: {
      globals: { window: 'readonly', setTimeout: 'readonly', setInterval: 'readonly' },
    },
    rules: {
      'torngat/shipped-imports': 'error',
      'no-eval': ['error', { allowIndirect: false }],
      'no-implied-eval': 'error',
      'no-new-func': 'error',
      'no-script-url': 'error',
      'no-restricted-syntax': ['error', ...banned(`${storage}|sessionStorage`, elsewhere)],
    },
  },
  {
    // What a sign-in leaves for its next page, in its own tab: this file, and only there.
    files: ['src/shared/journey.ts'],
    rules: { 'no-restricted-syntax': ['error', ...banned(storage, elsewhere)] },
  },
  {
    // A program on this computer that a passkey lets in gets its code from this file, and only here.
    files: ['src/sign-in/program.ts'],
    rules: {
      'no-restricted-syntax': ['error', ...banned(`${storage}|sessionStorage`, elsewhereOrHere)],
    },
  },
)
