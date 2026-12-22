import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    // Assets stay files: the CSP allows no `data:` URL but for images.
    assetsInlineLimit: 0,
  },
  test: {
    include: ['src/**/*.test.tsx', 'test/**/*.test.ts'],
    environment: 'happy-dom',
  },
})
