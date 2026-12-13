// Audit log export with filters (Admin Console -> Audit Log tab).
//
// Property: with the "Action" export filter set, "Download as CSV" produces
// a browser download named audit-log-<iso>.csv whose rows all carry that
// action. "auth.login.success" is guaranteed to exist because the login
// this spec performs writes one.
//
// Core ships CSV only; other formats come from plugins, so this spec
// exercises CSV.

import { test, expect } from '@playwright/test';
import { loginAndGoto } from './helpers/auth';

const ACTION = 'auth.login.success';

/** Minimal RFC 4180 line parser: handles quoted fields with commas and "" escapes. */
function parseCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quoted) {
      if (ch === '"' && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else if (ch === '"') {
        quoted = false;
      } else {
        cur += ch;
      }
    } else if (ch === '"') {
      quoted = true;
    } else if (ch === ',') {
      out.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
  }
  out.push(cur);
  return out;
}

test.describe('Audit log export with filters', () => {
  test('filter by action + CSV download only contains matching rows', async ({ page }) => {
    await loginAndGoto(page, '/admin', /admin console/i);
    await page.getByRole('tab', { name: /audit log/i }).click();

    // The export filter form sits under the "Export filters" heading; the
    // list filters below it have a similar "Action" field, so scope to it.
    const exportPanel = page
      .locator('div')
      .filter({ has: page.getByText(/^export filters$/i) })
      .filter({ has: page.getByRole('button', { name: /download as csv/i }) })
      .last();
    await expect(exportPanel).toBeVisible({ timeout: 10_000 });
    await exportPanel.getByRole('textbox', { name: /^action$/i }).fill(ACTION);

    const [download, response] = await Promise.all([
      page.waitForEvent('download', { timeout: 15_000 }),
      page.waitForResponse(
        (res) => res.url().includes('/admin/audit-log/export') && res.request().method() === 'GET',
      ),
      exportPanel.getByRole('button', { name: /download as csv/i }).click(),
    ]);

    expect(response.status()).toBe(200);
    expect(new URL(response.url()).searchParams.get('action')).toBe(ACTION);
    expect(download.suggestedFilename()).toMatch(/^audit-log-.*\.csv$/i);

    const path = await download.path();
    expect(path).toBeTruthy();
    const fs = await import('node:fs/promises');
    const raw = await fs.readFile(path as string, 'utf-8');
    const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
    expect(lines.length).toBeGreaterThan(1);

    const header = parseCsvLine(lines[0]);
    const actionIdx = header.indexOf('action');
    expect(actionIdx).toBeGreaterThanOrEqual(0);
    for (const line of lines.slice(1)) {
      expect(parseCsvLine(line)[actionIdx]).toBe(ACTION);
    }
  });
});
