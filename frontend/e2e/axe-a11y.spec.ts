/**
 * Accessibility CI gate (axe-a11y.spec.ts)
 *
 * For each route listed in ROUTES:
 *   - Logs in as admin
 *   - Navigates to the route
 *   - Runs axe-core via AxeBuilder
 *   - Fails the test if any "critical" or "serious" violations are found
 *   - Logs "moderate" violations as warnings without failing
 *
 * @axe-core/playwright@4.11.3 is installed as a devDependency.
 */

import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { loginAsAdmin } from './helpers/auth';

// Routes to audit. The route value is appended to the base URL as a hash
// fragment (the app uses hash routing).
const ROUTES: { name: string; hash: string }[] = [
  { name: 'Root / Dashboard', hash: '/' },
  { name: 'Devices', hash: '/devices' },
  { name: 'Switches', hash: '/switches' },
  { name: 'Topology', hash: '/topology' },
  { name: 'Alerts', hash: '/alerts' },
  { name: 'Settings', hash: '/settings' },
  { name: 'Two-Factor Setup', hash: '/two-factor' },
  { name: 'AI Chat', hash: '/ai-chat' },
];

// Impact levels that fail the test immediately.
const FAIL_IMPACTS = new Set(['critical', 'serious']);

for (const route of ROUTES) {
  test(`a11y: ${route.name}`, async ({ page }) => {
    await loginAsAdmin(page);

    // Navigate to the route.
    await page.goto(`/#${route.hash}`);

    // Wait for the page content to settle before running axe.
    await page.waitForLoadState('networkidle', { timeout: 15_000 }).catch(() => {
      // networkidle may time out on streaming routes - proceed anyway.
    });

    // Small stability delay to let React finish rendering.
    await page.waitForTimeout(500);

    // Run axe analysis on the whole page.
    const results = await new AxeBuilder({ page })
      // Exclude known third-party iframes (none present, but belt-and-suspenders).
      .exclude('iframe[src]')
      .analyze();

    // Separate violations by impact.
    const blockers = results.violations.filter(
      (v) => FAIL_IMPACTS.has(v.impact ?? ''),
    );
    const warnings = results.violations.filter(
      (v) => !FAIL_IMPACTS.has(v.impact ?? ''),
    );

    // Log moderate/minor violations as informational output.
    if (warnings.length > 0) {
      console.warn(
        `[axe] ${route.name}: ${warnings.length} non-critical violation(s):`,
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
        `Found ${blockers.length} critical/serious axe violation(s) on "${route.name}":\n${details}`,
      ).toHaveLength(0);
    }
  });
}
