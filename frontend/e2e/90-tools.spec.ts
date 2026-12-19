// Network Tools page: every tab accepts input, kicks off a background run
// (POST /tools/{kind}/runs -> 202), and renders the run's terminal state.
//
// The backend runs the probe from inside its container, so a target may be
// unreachable (no ICMP capability, no route). Each test therefore accepts
// either the tool's result panel or the error Alert the page renders for a
// run that ended in status "error". What must not happen is a run that never
// settles or a client-side validation error for valid input.
//
// The probe target is 192.0.2.1 (TEST-NET-1, RFC 5737, never routed). The
// outbound policy rejects loopback targets with 422, so 127.0.0.1 is not an
// option. Private and documentation addresses are allowed, and an unrouted
// one gives the same outcome on every machine.
//
// Manual equivalent:
//   1. Open #/tools. DNS: "example.com", Run: a table with a Resolver column.
//   2. Ping / Traceroute / MTU: "192.0.2.1", Run: statistics or an error.
//   3. Port Scan: "192.0.2.1" + "22,80,443", Run: a table with a Port column.

import { test, expect, type Locator, type Page } from '@playwright/test';
import { loginAndGoto } from './helpers/auth';

const TOOL_TABS = ['DNS', 'Ping', 'Traceroute', 'Port Scan', 'MTU'];

/** Never routed, so probes time out instead of reaching a host. */
const PROBE_TARGET = '192.0.2.1';

/** The panel of the currently selected tab (the others are hidden). */
function activePanel(page: Page): Locator {
  return page.getByRole('tabpanel');
}

/**
 * Click Run, wait for the 202 kickoff, then wait until the panel shows
 * either `resultSignature` or the error Alert for a failed run.
 */
async function runAndAwaitOutcome(page: Page, kind: string, resultSignature: Locator) {
  const panel = activePanel(page);
  const kickoff = page.waitForResponse(
    (res) => res.url().includes(`/tools/${kind}/runs`) && res.request().method() === 'POST',
    { timeout: 15_000 },
  );
  await panel.getByRole('button', { name: /^run/i }).click();
  const res = await kickoff;
  expect(res.status(), await res.text()).toBe(202);

  // No client-side validation error for this input.
  await expect(panel.getByText(/is required|enter a valid/i)).toHaveCount(0);

  // The severity="info" alert says "Started at ..." while running; any other
  // alert in the panel is the error Alert for a run that ended in "error".
  const failed = panel.getByRole('alert').filter({ hasNotText: /started at/i });
  await expect(resultSignature.or(failed).first()).toBeVisible({ timeout: 45_000 });
  // The "running" info alert is gone once the run settles.
  await expect(panel.getByText(/started at .* you can navigate away/i)).toHaveCount(0, {
    timeout: 45_000,
  });
}

test.describe('Tools page', () => {
  // A probe to an unrouted target runs until its per-tool timeout (the MTU
  // search takes about 20 s), on top of the login.
  test.describe.configure({ timeout: 90_000 });

  test.beforeEach(async ({ page }) => {
    await loginAndGoto(page, '/tools', /network tools/i);
  });

  test('page renders all 5 tabs', async ({ page }) => {
    const tablist = page.getByRole('tablist', { name: /network tool tabs/i });
    for (const label of TOOL_TABS) {
      await expect(tablist.getByRole('tab', { name: label, exact: true })).toBeVisible();
    }
    await expect(page.getByRole('heading', { name: /recent runs/i })).toBeVisible();
  });

  test('DNS: resolves a hostname', async ({ page }) => {
    await page.getByRole('tab', { name: 'DNS', exact: true }).click();
    const panel = activePanel(page);
    await panel.getByLabel(/^hostname/i).fill('example.com');
    await runAndAwaitOutcome(
      page,
      'dns',
      panel.getByRole('columnheader', { name: /^resolver$/i }),
    );
  });

  test('Ping: probes a target', async ({ page }) => {
    await page.getByRole('tab', { name: 'Ping', exact: true }).click();
    const panel = activePanel(page);
    await panel.getByLabel(/^target/i).fill(PROBE_TARGET);
    await panel.getByLabel(/^count/i).fill('1');
    await runAndAwaitOutcome(page, 'ping', panel.getByText(/^received$/i));
  });

  test('Traceroute: traces a target', async ({ page }) => {
    await page.getByRole('tab', { name: 'Traceroute', exact: true }).click();
    const panel = activePanel(page);
    await panel.getByLabel(/^target/i).fill(PROBE_TARGET);
    await runAndAwaitOutcome(
      page,
      'traceroute',
      panel.getByRole('columnheader', { name: /^hop$/i }),
    );
  });

  test('Port Scan: scans a port list', async ({ page }) => {
    await page.getByRole('tab', { name: 'Port Scan', exact: true }).click();
    const panel = activePanel(page);
    await panel.getByLabel(/^target/i).fill(PROBE_TARGET);
    await panel.getByLabel(/^ports/i).fill('22,80,443');
    await runAndAwaitOutcome(
      page,
      'port_scan',
      panel.getByRole('columnheader', { name: /^port$/i }),
    );
  });

  test('MTU: probes path MTU', async ({ page }) => {
    await page.getByRole('tab', { name: 'MTU', exact: true }).click();
    const panel = activePanel(page);
    await panel.getByLabel(/^target/i).fill(PROBE_TARGET);
    await runAndAwaitOutcome(page, 'mtu', panel.getByText(/^path mtu$/i));
  });
});
