import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // No public/ directory: its files would be shipped as they are, past the lint.
  publicDir: false,
  build: {
    // Assets stay files: the CSP allows no `data:` URL but for images.
    assetsInlineLimit: 0,
  },
  test: {
    include: ['**/*.test.{ts,tsx}'],
    environment: 'happy-dom',
  },
})
