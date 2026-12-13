// AI Chat page.
//
// The backend needs a real provider key to answer, so the whole file is
// skipped unless ANTHROPIC_API_KEY is set in the environment running
// Playwright (CI does not set it; run locally with a key to exercise it).
//
// Covers:
//   - #/ai-settings shows a "Test Connection" button for the Anthropic
//     provider card.
//   - #/ai-chat: send "How many switches do I have?" and get an assistant
//     reply that shows a tool badge for list_switches.

import { test, expect } from '@playwright/test';
import { loginAsAdmin } from './helpers/auth';

const hasAnthropicKey = Boolean(process.env.ANTHROPIC_API_KEY);

test.describe('AI Chat', () => {
  test.skip(!hasAnthropicKey, 'ANTHROPIC_API_KEY not set - skipping AI chat tests');

  test.beforeEach(async ({ page }) => {
    await loginAsAdmin(page);
  });

  test('AI settings shows a Test Connection button for Anthropic', async ({ page }) => {
    await page.goto('/#/ai-settings');
    await expect(
      page.getByRole('button', { name: /test anthropic connection/i }),
    ).toBeVisible({ timeout: 10_000 });
  });

  test('sends a message and receives a reply with a tool-call badge', async ({ page }) => {
    await page.goto('/#/ai-chat');
    await expect(page.getByRole('heading', { name: /^ai chat$/i, level: 1 })).toBeVisible({
      timeout: 10_000,
    });

    const input = page.getByPlaceholder(/ask about your network/i);
    await expect(input).toBeVisible({ timeout: 10_000 });
    await input.fill('How many switches do I have?');
    await page.getByRole('button', { name: /send message/i }).click();

    // Tool badge rendered from the assistant message's tool_calls_json.
    await expect(page.getByText(/^list_switches$/)).toBeVisible({ timeout: 60_000 });
  });
});
