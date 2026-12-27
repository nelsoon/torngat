import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import type { Plugin } from 'vite'
import { defineConfig } from 'vitest/config'

/** The page of each of the operator's two names. Each has a build of its own: they share no file. */
const pages: Record<string, string> = { 'sign-in': 'sign-in.html', application: 'index.html' }

/** The page's file is `index.html` in either build, as sites.json says. */
const asIndex: Plugin = {
  name: 'torngat-as-index',
  enforce: 'post',
  generateBundle(_, bundle) {
    const page = bundle['sign-in.html']
    if (page?.type !== 'asset') return
    delete bundle['sign-in.html']
    this.emitFile({ type: 'asset', fileName: 'index.html', source: page.source })
  },
}

export default defineConfig(({ mode }) => ({
  plugins: [react(), tailwindcss(), asIndex],
  // No public/ directory: its files would be shipped as they are, past the lint.
  publicDir: false,
  build: {
    outDir: `dist/${mode}`,
    rollupOptions: { input: pages[mode] ?? 'index.html' },
    // Assets stay files: the CSP allows no `data:` URL but for images.
    assetsInlineLimit: 0,
    // Browsers with passkeys have it.
    modulePreload: { polyfill: false },
  },
  test: {
    include: ['**/*.test.{ts,tsx}'],
    environment: 'happy-dom',
  },
}))
