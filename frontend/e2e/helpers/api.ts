/**
 * Thin REST helper for seeding and cleaning up test data.
 *
 * Talks to the backend through the frontend origin (PW_BASE_URL). Both the
 * Vite dev server and the production nginx image proxy every API prefix to
 * the backend, so the cookies the backend sets are same-origin, exactly as
 * they are for the browser.
 *
 * Auth is the cookie flow the SPA uses: POST /auth/login sets the HttpOnly
 * access_token cookie plus a readable csrf_token cookie, and every mutating
 * call echoes the CSRF cookie back in X-CSRF-Token (double-submit pattern).
 */

import { request, type APIRequestContext } from '@playwright/test';
import { TEST_PASSWORD, TEST_USER } from './auth';

export const BASE_URL = process.env.PW_BASE_URL || 'http://localhost:5173';

export interface Api {
  ctx: APIRequestContext;
  /** Headers to attach to POST / PUT / PATCH / DELETE. */
  csrf: Record<string, string>;
  dispose(): Promise<void>;
}

export async function apiLogin(
  user: string = TEST_USER,
  password: string = TEST_PASSWORD,
): Promise<Api> {
  const ctx = await request.newContext({ baseURL: BASE_URL });
  const login = await ctx.post('/auth/login', { form: { username: user, password } });
  if (!login.ok()) {
    const detail = `${login.status()} ${await login.text()}`;
    await ctx.dispose();
    throw new Error(`API login as ${user} failed: ${detail}`);
  }
  const token =
    (await ctx.storageState()).cookies.find((c) => c.name === 'csrf_token')?.value ?? '';
  return {
    ctx,
    csrf: { 'X-CSRF-Token': token },
    dispose: () => ctx.dispose(),
  };
}

export interface SwitchRow {
  id: number;
  name: string;
  ip_address: string;
  device_type: string | null;
}

export async function listSwitches(api: Api): Promise<SwitchRow[]> {
  const res = await api.ctx.get('/switches');
  if (!res.ok()) throw new Error(`GET /switches -> ${res.status()}`);
  return (await res.json()) as SwitchRow[];
}

/**
 * Create a switch with the "mock" driver. Mock drivers never open SSH and
 * produce a handful of fake devices per scan, so the address is never
 * contacted. The name is unique per call so re-runs never collide.
 * `deviceType` picks another mock driver (cisco_mock, aruba_mock, ...).
 */
export async function createMockSwitch(
  api: Api,
  opts: { name?: string; ip?: string; deviceType?: string } = {},
): Promise<SwitchRow> {
  const suffix = `${Date.now()}-${Math.floor(Math.random() * 1000)}`;
  const body = {
    name: opts.name ?? `e2e-mock-${suffix}`,
    ip_address: opts.ip ?? `10.255.${Math.floor(Math.random() * 250) + 1}.${Math.floor(Math.random() * 250) + 1}`,
    port: 22,
    username: 'e2e',
    password: 'e2e-not-used',
    device_type: opts.deviceType ?? 'mock',
  };
  const res = await api.ctx.post('/switches', { headers: api.csrf, data: body });
  if (!res.ok()) throw new Error(`POST /switches -> ${res.status()} ${await res.text()}`);
  return (await res.json()) as SwitchRow;
}

export async function deleteSwitch(api: Api, id: number): Promise<void> {
  const res = await api.ctx.delete(`/switches/${id}`, { headers: api.csrf });
  if (!res.ok() && res.status() !== 404) {
    throw new Error(`DELETE /switches/${id} -> ${res.status()}`);
  }
}

/** Return an existing mock switch, creating one when the inventory is empty. */
export async function ensureMockSwitch(api: Api): Promise<{ sw: SwitchRow; created: boolean }> {
  const existing = await listSwitches(api);
  const mock = existing.find((s) => (s.device_type ?? '').includes('mock'));
  if (mock) return { sw: mock, created: false };
  return { sw: await createMockSwitch(api), created: true };
}

export interface ScanStatus {
  status: 'pending' | 'running' | 'success' | 'failure';
  device_count?: number | null;
  error_message?: string | null;
}

/**
 * POST /scan (202 + scan_id, or 409 when one is already running) and poll
 * GET /scans/{id} until it settles. Throws on failure or timeout.
 */
export async function runScanAndWait(api: Api, timeoutMs = 90_000): Promise<ScanStatus> {
  const start = await api.ctx.post('/scan', { headers: api.csrf });
  let scanId: number | undefined;
  if (start.status() === 202) {
    scanId = ((await start.json()) as { scan_id: number }).scan_id;
  } else if (start.status() === 409) {
    scanId = ((await start.json()) as { scan_id?: number }).scan_id;
  }
  if (scanId === undefined) {
    throw new Error(`POST /scan -> ${start.status()} ${await start.text()}`);
  }
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await api.ctx.get(`/scans/${scanId}`);
    if (res.ok()) {
      const body = (await res.json()) as ScanStatus;
      if (body.status === 'success') return body;
      if (body.status === 'failure') {
        throw new Error(`scan ${scanId} failed: ${body.error_message ?? 'unknown'}`);
      }
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error(`scan ${scanId} did not finish within ${timeoutMs}ms`);
}

export async function listDevices(api: Api): Promise<Array<{ id: number }>> {
  const res = await api.ctx.get('/devices');
  if (!res.ok()) throw new Error(`GET /devices -> ${res.status()}`);
  return (await res.json()) as Array<{ id: number }>;
}

/** Make sure at least one device row exists by scanning a mock switch. */
export async function ensureDevices(api: Api): Promise<void> {
  if ((await listDevices(api)).length > 0) return;
  await ensureMockSwitch(api);
  await runScanAndWait(api);
}
