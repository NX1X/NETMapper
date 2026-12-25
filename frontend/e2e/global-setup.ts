// Runs once before the suite. Marks the welcome as seen for the test user
// through the API (POST /me/welcome-seen), so the first-run guide dialog
// does not open by itself and cover the dashboard heading the specs assert
// on. Page tours are dismissed client-side through .auth/storage-state.json.
import { request, type FullConfig } from '@playwright/test';

export default async function globalSetup(config: FullConfig) {
  const baseURL = (config.projects[0]?.use.baseURL as string) || 'http://localhost:5173';
  const user = process.env.PW_TEST_USER || 'admin';
  const password = process.env.PW_TEST_PASSWORD || 'ChangeMe-E2E-Bootstrap-2026!';

  const api = await request.newContext({ baseURL });
  const login = await api.post('/auth/login', { form: { username: user, password } });
  if (!login.ok()) {
    console.warn(`global-setup: login as ${user} failed (${login.status()}); first-run guide not dismissed`);
    await api.dispose();
    return;
  }
  // Same double-submit CSRF scheme the SPA uses: the readable cookie goes
  // back in the X-CSRF-Token header.
  const csrf = (await api.storageState()).cookies.find((c) => c.name === 'csrf_token')?.value ?? '';
  const seen = await api.post('/me/welcome-seen', { headers: { 'X-CSRF-Token': csrf } });
  if (!seen.ok()) console.warn(`global-setup: /me/welcome-seen returned ${seen.status()}`);
  await api.dispose();
}
