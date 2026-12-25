import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: './e2e',
  // Marks the welcome as seen for the test user, so the first-run guide
  // does not open by itself (see the file).
  globalSetup: './e2e/global-setup.ts',
  fullyParallel: true,
  retries: process.env.CI ? 2 : 0,
  workers: process.env.CI ? 1 : undefined,  // 1 in CI for stable AppBar state
  reporter: [['html', { open: 'never' }], ['list']],
  use: {
    baseURL: process.env.PW_BASE_URL || 'http://localhost:5173',
    trace: 'on-first-retry',
    screenshot: 'only-on-failure',
    // Presets the client-side dismiss flags of the per-page tours so no
    // overlay covers the page in a fresh browser context. No auth cookie here: login specs exercise the real flow.
    storageState: './e2e/.auth/storage-state.json',
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
});
