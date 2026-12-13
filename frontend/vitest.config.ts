// Vitest configuration.
//
// Kept separate from vite.config.ts so the production `vite build` does
// not pull in test-only types/plugins. The React plugin is still needed
// here so .tsx files transform under test.

import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import { proAliasTarget } from './pro-alias';

export default defineConfig({
  plugins: [react()],
  // Edition extension seam. Must stay in sync with vite.config.ts.
  resolve: { alias: { '@netmapper/pro': proAliasTarget() } },
  test: {
    environment: 'jsdom',
    globals: true,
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
