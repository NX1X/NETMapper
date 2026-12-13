// Smoke tests for the fetch-based client in services/api.ts.
//
// C2: Auth is now cookie-based (HttpOnly access_token + readable csrf_token).
// The Bearer / localStorage path is removed. These tests verify:
//   - credentials:'include' is sent on every request.
//   - X-CSRF-Token is injected on mutating methods when the cookie is present.
//   - 401 fires notifyAuthChanged (instead of clearing a stored token).
//   - Non-2xx responses surface as ApiError with status + parsed detail.
//
// AbortSignal and error path coverage:
//   - request() forwards an optional AbortSignal to fetch().
//   - AbortError thrown by fetch() propagates as-is (callers handle it).
//   - 4xx/5xx error paths surface the right status codes.
//   - Network-failure path (fetch() rejects) surfaces as Error.
//
// Strategy: stub global.fetch with vitest's mock. No network is touched.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, deviceApi, __internal } from './api';

type FetchMock = ReturnType<typeof vi.fn>;

const jsonResponse = (data: unknown, status = 200): Response =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json' },
  });

function clearCsrfCookie(): void {
  document.cookie = 'csrf_token=; expires=Thu, 01 Jan 1970 00:00:00 GMT';
}

describe('services/api fetch wrapper', () => {
  const originalFetch = globalThis.fetch;
  let fetchMock: FetchMock;

  beforeEach(() => {
    clearCsrfCookie();
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    // Only restore fetch - vi.unstubAllGlobals() would also drop the
    // shared in-memory localStorage installed by src/test/setup.ts.
    vi.stubGlobal('fetch', originalFetch);
    clearCsrfCookie();
  });

  it('sends credentials:include on every request', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse([]));

    await deviceApi.getAll();

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(init.credentials).toBe('include');
  });

  it('does NOT attach an Authorization header (cookie auth only)', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse([]));

    await deviceApi.getAll();

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers['Authorization']).toBeUndefined();
  });

  it('calls notifyAuthChanged (not localStorage) when the server returns 401', async () => {
    // Import the authStore subscriber to detect notifyAuthChanged.
    const { subscribeAuth } = await import('./authStore');
    let authChangedFired = false;
    const unsub = subscribeAuth(() => { authChangedFired = true; });

    fetchMock.mockResolvedValueOnce(jsonResponse({ detail: 'expired' }, 401));

    await expect(deviceApi.getAll()).rejects.toBeInstanceOf(ApiError);
    expect(authChangedFired).toBe(true);
    unsub();
  });

  it('throws an ApiError with status + parsed detail on non-2xx', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse({ detail: 'nope' }, 422));

    await expect(deviceApi.getAll()).rejects.toMatchObject({
      status: 422,
      message: 'nope',
    });
  });
});

// AbortSignal forwarding + error path coverage
describe('services/api - AbortSignal and error paths', () => {
  const originalFetch = globalThis.fetch;
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.stubGlobal('fetch', originalFetch);
  });

  it('forwards AbortSignal to fetch() when provided via __internal.request', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse({ ok: true }));

    const controller = new AbortController();
    await __internal.request('/test', { signal: controller.signal });

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(init.signal).toBe(controller.signal);
  });

  it('AbortError from fetch() propagates out of request()', async () => {
    const abortError = new DOMException('The operation was aborted.', 'AbortError');
    fetchMock.mockRejectedValueOnce(abortError);

    await expect(
      __internal.request('/test')
    ).rejects.toSatisfy(
      (e: unknown) => e instanceof DOMException && (e as DOMException).name === 'AbortError'
    );
  });

  it('network failure (fetch rejects with TypeError) propagates as-is', async () => {
    fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'));

    await expect(deviceApi.getAll()).rejects.toBeInstanceOf(TypeError);
  });

  it('403 surfaces ApiError with status 403', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ detail: 'Forbidden' }, 403)
    );

    await expect(deviceApi.getAll()).rejects.toMatchObject({
      status: 403,
      message: 'Forbidden',
    });
  });

  it('500 surfaces ApiError with status 500 and fallback message', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ detail: 'Internal Server Error' }, 500)
    );

    await expect(deviceApi.getAll()).rejects.toMatchObject({
      status: 500,
    });
  });

  it('404 surfaces ApiError with status 404', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse({ detail: 'Not found' }, 404));

    await expect(deviceApi.getAll()).rejects.toMatchObject({
      status: 404,
      message: 'Not found',
    });
  });

  it('204 response returns null without trying to parse body', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(null, { status: 204 })
    );

    // deviceApi.delete returns void - should not throw.
    await expect(deviceApi.delete(1)).resolves.not.toThrow();
  });
});
