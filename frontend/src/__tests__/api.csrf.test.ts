// Tests asserting that api.ts injects X-CSRF-Token on mutating methods (C2).

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

// We need to stub fetch before importing api.ts so the module closes over
// the stubbed version. Use vi.stubGlobal for that.

function makeFetchStub(status = 200, body: unknown = {}) {
  return vi.fn().mockResolvedValue({
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => 'application/json' },
    json: async () => body,
    text: async () => String(body),
  });
}

function setCsrfCookie(value: string): void {
  document.cookie = `csrf_token=${encodeURIComponent(value)}`;
}

function clearCsrfCookie(): void {
  document.cookie = 'csrf_token=; expires=Thu, 01 Jan 1970 00:00:00 GMT';
}

describe('api.ts CSRF header injection', () => {
  let fetchStub: ReturnType<typeof vi.fn>;

  beforeEach(async () => {
    fetchStub = makeFetchStub(200, { id: 1 });
    vi.stubGlobal('fetch', fetchStub);
    // Ensure a clean cookie state.
    clearCsrfCookie();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    clearCsrfCookie();
  });

  it('injects X-CSRF-Token header on POST when cookie is present', async () => {
    setCsrfCookie('test-csrf-value');
    // Dynamic import ensures the module re-reads getCsrfToken() at call time.
    const { __internal } = await import('../services/api');
    await __internal.request('/test', { method: 'POST', body: {} }).catch(() => {});
    const [, init] = fetchStub.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers['X-CSRF-Token']).toBe('test-csrf-value');
  });

  it('injects X-CSRF-Token header on PUT', async () => {
    setCsrfCookie('put-csrf');
    const { __internal } = await import('../services/api');
    await __internal.request('/test', { method: 'PUT', body: {} }).catch(() => {});
    const [, init] = fetchStub.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers['X-CSRF-Token']).toBe('put-csrf');
  });

  it('injects X-CSRF-Token header on DELETE', async () => {
    setCsrfCookie('del-csrf');
    const { __internal } = await import('../services/api');
    await __internal.request('/test', { method: 'DELETE' }).catch(() => {});
    const [, init] = fetchStub.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers['X-CSRF-Token']).toBe('del-csrf');
  });

  it('does NOT inject X-CSRF-Token on GET', async () => {
    setCsrfCookie('get-csrf');
    const { __internal } = await import('../services/api');
    await __internal.request('/test', { method: 'GET' }).catch(() => {});
    const [, init] = fetchStub.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers['X-CSRF-Token']).toBeUndefined();
  });

  it('omits X-CSRF-Token when csrf_token cookie is absent', async () => {
    clearCsrfCookie();
    const { __internal } = await import('../services/api');
    await __internal.request('/test', { method: 'POST', body: {} }).catch(() => {});
    const [, init] = fetchStub.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers['X-CSRF-Token']).toBeUndefined();
  });

  it('sends credentials: include on every request', async () => {
    const { __internal } = await import('../services/api');
    await __internal.request('/test').catch(() => {});
    const [, init] = fetchStub.mock.calls[0] as [string, RequestInit];
    expect(init.credentials).toBe('include');
  });
});
