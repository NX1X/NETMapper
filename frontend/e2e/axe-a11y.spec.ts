/**
 * Accessibility CI gate (axe-a11y.spec.ts)
 *
 * Every route in ROUTES is audited twice, once in the light theme and once in
 * the dark theme. For each run the spec:
 *   - forces the theme through localStorage['theme-mode'] before any page
 *     script runs (see helpers/theme.ts)
 *   - logs in as admin and navigates to the route
 *   - runs axe-core via AxeBuilder
 *   - fails the test if any "critical" or "serious" violations are found
 *   - logs "moderate" and "minor" violations as warnings without failing
 *
 * The login screen is audited too, before login, in both themes.
 *
 * @axe-core/playwright@4.11.3 is installed as a devDependency.
 */

import { test, expect, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { loginAsAdmin, usernameField } from './helpers/auth';
import { THEME_MODES, forceThemeMode, settle, type ThemeMode } from './helpers/theme';

// Routes to audit. The route value is appended to the base URL as a hash
// fragment (the app uses hash routing, see src/hooks/useHashRoute.ts).
const ROUTES: { name: string; hash: string }[] = [
  { name: 'Root / Dashboard', hash: '/' },
  { name: 'Statistics', hash: '/statistics' },
  { name: 'Devices', hash: '/devices' },
  { name: 'Switches', hash: '/switches' },
  { name: 'Topology', hash: '/topology' },
  { name: 'Alerts', hash: '/alerts' },
  { name: 'Settings', hash: '/settings' },
  { name: 'DHCP Sources', hash: '/dhcp-sources' },
  { name: 'Admin', hash: '/admin' },
  { name: 'Two-Factor Setup', hash: '/two-factor' },
  { name: 'AI Chat', hash: '/ai-chat' },
];

// Impact levels that fail the test immediately.
const FAIL_IMPACTS = new Set(['critical', 'serious']);

// Known findings, excluded from the audit until the change that fixes them
// lands. Each one is in a file that an open pull request also changes, so it
// is not fixed here. Remove the entry together with the fix.
const KNOWN_ISSUES: { page: string; mode: ThemeMode; selector: string; todo: string }[] = [
  {
    // color-contrast: the version line on the blue hero is white at 0.7
    // opacity on #1565c0 (3.66:1). On the navy hero of the new palette it
    // clears 4.5:1.
    page: 'Login',
    mode: 'light',
    selector: 'span.MuiTypography-caption:has(> a[href^="https://netmapper"])',
    todo: 'TODO(0.3.0 PR 2, new palette): remove once the navy primary lands.',
  },
  {
    // color-contrast: the "admin" role chip is white on #f44336 (3.68:1).
    // The new palette's dark error colour takes dark text (8.62:1).
    page: 'Admin',
    mode: 'dark',
    selector: '.MuiChip-colorError',
    todo: 'TODO(0.3.0 PR 2, new palette): remove once the status colours land.',
  },
  {
    // label-content-name-mismatch: the visible label is not part of the
    // accessible name "Add a new DHCP source".
    page: 'DHCP Sources',
    mode: 'light',
    selector: 'button[aria-label="Add a new DHCP source"]',
    todo: 'TODO(0.3.0 PR 4b, after the host key UI): match the aria-label to the label.',
  },
  {
    page: 'DHCP Sources',
    mode: 'dark',
    selector: 'button[aria-label="Add a new DHCP source"]',
    todo: 'TODO(0.3.0 PR 4b, after the host key UI): match the aria-label to the label.',
  },
];

async function audit(page: Page, name: string, mode: ThemeMode): Promise<void> {
  const label = `${name} (${mode})`;
  // Exclude known third-party iframes (none present, but belt-and-suspenders).
  let builder = new AxeBuilder({ page }).exclude('iframe[src]');
  for (const known of KNOWN_ISSUES) {
    if (known.page !== name || known.mode !== mode) continue;
    console.info(`[axe] ${label}: excluded ${known.selector} - ${known.todo}`);
    builder = builder.exclude(known.selector);
  }
  const results = await builder.analyze();

  const blockers = results.violations.filter((v) => FAIL_IMPACTS.has(v.impact ?? ''));
  const warnings = results.violations.filter((v) => !FAIL_IMPACTS.has(v.impact ?? ''));

  // Log moderate/minor violations as informational output.
  if (warnings.length > 0) {
    console.warn(
      `[axe] ${label}: ${warnings.length} non-critical violation(s):`,
      warnings.map((v) => `${v.id} (${v.impact}): ${v.description}`).join('\n  '),
    );
  }

  // Fail on critical/serious violations.
  if (blockers.length > 0) {
    const details = blockers
      .map(
        (v) =>
          `  [${v.impact}] ${v.id}: ${v.description}\n` +
          v.nodes
            .slice(0, 3)
            .map((n) => `    -> ${n.html}`)
            .join('\n'),
      )
      .join('\n');

    expect(
      blockers,
      `Found ${blockers.length} critical/serious axe violation(s) on "${label}":\n${details}`,
    ).toHaveLength(0);
  }
}

for (const mode of THEME_MODES) {
  test.describe(`a11y (${mode})`, () => {
    test.beforeEach(async ({ page }) => {
      await forceThemeMode(page, mode);
    });

    test(`a11y: Login (${mode})`, async ({ page }) => {
      await page.goto('/');
      // Login.tsx shows a spinner until GET /auth/bootstrap-status answers.
      await expect(usernameField(page)).toBeVisible({ timeout: 30_000 });
      await settle(page);
      await audit(page, 'Login', mode);
    });

    for (const route of ROUTES) {
      test(`a11y: ${route.name} (${mode})`, async ({ page }) => {
        await loginAsAdmin(page);
        await page.goto(`/#${route.hash}`);
        await settle(page);
        await audit(page, route.name, mode);
      });
    }
  });
}
