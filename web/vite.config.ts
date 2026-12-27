import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

/** The pages of each of the operator's two names. Each name has a build of its own: they share no file. */
const pages: Record<string, string[]> = {
  'sign-in': ['sign-in.html', 'sso.html'],
  application: ['index.html'],
}

export default defineConfig(({ mode }) => ({
  plugins: [react(), tailwindcss()],
  // No public/ directory: its files would be shipped as they are, past the lint.
  publicDir: false,
  build: {
    outDir: `dist/${mode}`,
    rollupOptions: { input: pages[mode] ?? ['index.html'] },
    // Assets stay files: the CSP allows no `data:` URL but for images.
    assetsInlineLimit: 0,
    // Goes with the pages into a release (scripts/release/build-pages.sh).
    license: true,
    // Browsers with passkeys have it.
    modulePreload: { polyfill: false },
  },
  test: {
    include: ['**/*.test.{ts,tsx}'],
    environment: 'happy-dom',
  },
}))
