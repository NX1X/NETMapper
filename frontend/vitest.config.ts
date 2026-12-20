// Vitest configuration.
//
// Kept separate from vite.config.ts so the production `vite build` does
// not pull in test-only types/plugins. The React plugin is still needed
// here so .tsx files transform under test.

import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import { extensionUiAliasTarget } from './extension-ui-alias';

export default defineConfig({
  plugins: [react()],
  // Edition extension seam. Must stay in sync with vite.config.ts.
  resolve: { alias: { '@netmapper/extension-ui': extensionUiAliasTarget() } },
  test: {
    environment: 'jsdom',
    globals: true,
    // CI runners are slower and shared (a full run took 16 min on the lab
    // runner, 2026-12-18), so a render test can pass 5 s there with no bug.
    // CI gets 20 s; local runs keep the 5 s default so slow tests still show.
    testTimeout: process.env.CI ? 20_000 : 5_000,
    setupFiles: ['./src/test/setup.ts'],
    include: ['src/**/*.{test,spec}.{ts,tsx}'],
    // Playwright e2e specs live in e2e/ and import @playwright/test which is
    // not installed yet (gated by the security-auditor review). Exclude the
    // directory so Vitest never tries to collect or run those files.
    exclude: ['e2e/**'],
    css: false,
    // Stub CSS imports from node_modules (e.g. @mui/x-data-grid/esm/index.css)
    // so they resolve to an empty module instead of throwing on unknown extension.
    server: {
      deps: {
        inline: ['@mui/x-data-grid'],
      },
    },
  },
});
