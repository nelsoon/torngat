import { defineConfig, devices } from '@playwright/test'

// Run by scripts/sign-in-check.sh, as real/playwright.config.ts is, with the Chrome that is installed: the
// browser that Playwright brings binds no session. Chrome has no store of keys on Linux, so the second feature
// has it keep them in software. Its sandbox is on, as without a switch.
const features = 'DeviceBoundSessions,EnableBoundSessionCredentialsSoftwareKeysForManualTesting'

export default defineConfig({
  testDir: '.',
  forbidOnly: true,
  outputDir: process.env.RESULTS!,
  use: {
    ...devices['Desktop Chrome'],
    channel: 'chrome',
    launchOptions: {
      chromiumSandbox: true,
      args: [
        `--host-resolver-rules=${process.env.WHERE}`,
        `--ignore-certificate-errors-spki-list=${process.env.TRUSTED}`,
        `--enable-features=${features}`,
      ],
    },
  },
})
