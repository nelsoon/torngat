import js from '@eslint/js'
import { defineConfig, globalIgnores } from 'eslint/config'
import tseslint from 'typescript-eslint'

/**
 * Refuses every place one of `selectors` matches, with `message`.
 * @param {string} message
 * @param {...string} selectors
 */
const ban = (message, ...selectors) => selectors.map((selector) => ({ selector, message }))

const rawHtml = 'innerHTML|outerHTML|insertAdjacentHTML|createContextualFragment|srcdoc|srcDoc'
const storage = 'localStorage|sessionStorage|indexedDB'
const elsewhere = '/(https?|wss?):\\u002F\\u002F|^\\u002F\\u002F/i'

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
    // What is shipped to the browser.
    files: ['src/**/*.{ts,tsx}'],
    ignores: ['src/**/*.test.tsx'],
    // What `no-eval` and `no-implied-eval` need to know is the browser's.
    languageOptions: {
      globals: { window: 'readonly', setTimeout: 'readonly', setInterval: 'readonly' },
    },
    rules: {
      'no-eval': ['error', { allowIndirect: false }],
      'no-implied-eval': 'error',
      'no-new-func': 'error',
      'no-script-url': 'error',
      'no-restricted-syntax': [
        'error',
        ...ban(
          'No raw HTML: render text as React children.',
          "[name='dangerouslySetInnerHTML']",
          "Literal[value='dangerouslySetInnerHTML']",
          `MemberExpression[property.name=/^(${rawHtml})$/]`,
          `MemberExpression[property.value=/^(${rawHtml})$/]`,
          `JSXAttribute[name.name=/^(${rawHtml})$/]`,
          "MemberExpression[object.name='document'][property.name=/^writel?n?$/]",
        ),
        ...ban(
          'Nothing is kept in browser storage.',
          `Identifier[name=/^(${storage})$/]`,
          `Literal[value=/^(${storage})$/]`,
        ),
        ...ban(
          'No inline script or style: the CSP refuses them. Use classes.',
          "JSXAttribute[name.name='style']",
          'JSXOpeningElement[name.name=/^(script|style)$/]',
          "CallExpression[callee.property.name='createElement'][arguments.0.value=/^(script|style)$/i]",
          "CallExpression[callee.property.name='setAttribute'][arguments.0.value=/^(style$|on)/i]",
        ),
        ...ban(
          'No third-party origin: everything is served from the bundle and the API.',
          `Literal[value=${elsewhere}]`,
          `TemplateElement[value.raw=${elsewhere}]`,
          `JSXText[value=${elsewhere}]`,
        ),
      ],
    },
  },
)
