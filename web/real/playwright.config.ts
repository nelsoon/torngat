import { defineConfig, devices } from '@playwright/test'

// Run by scripts/sign-in-check.sh, which starts the real programs and says where they are.
export default defineConfig({
  testDir: '.',
  forbidOnly: true,
  outputDir: process.env.RESULTS!,
  use: {
    ...devices['Desktop Chrome'],
    launchOptions: {
      args: [
        `--host-resolver-rules=${process.env.WHERE}`,
        `--ignore-certificate-errors-spki-list=${process.env.TRUSTED}`,
      ],
    },
  },
})
