// ApiError carries the backend's machine error `code` when the body has one.
//
// The backend answers every error with {"detail": ..., "code": "..."}.
// Older backends and non-JSON bodies have no code; `.code` is then undefined
// and `.message` still comes from `detail`.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, deviceApi } from './api';

const jsonResponse = (data: unknown, status: number): Response =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json' },
  });

describe('ApiError.code', () => {
  const originalFetch = globalThis.fetch;
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.stubGlobal('fetch', originalFetch);
  });

  it('reads code from the error body', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ detail: 'Device not found', code: 'not_found' }, 404),
    );
    const err = await deviceApi.getById(9).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    const apiErr = err as ApiError;
    expect(apiErr.status).toBe(404);
    expect(apiErr.code).toBe('not_found');
    expect(apiErr.message).toBe('Device not found');
  });

  it('keeps the 422 detail list and reads validation_error', async () => {
    const body = {
      detail: [{ loc: ['query', 'limit'], msg: 'too small', type: 'greater_than_equal' }],
      code: 'validation_error',
    };
    fetchMock.mockResolvedValueOnce(jsonResponse(body, 422));
    const err = (await deviceApi.getAll().catch((e: unknown) => e)) as ApiError;
    expect(err.code).toBe('validation_error');
    expect(err.data).toEqual(body);
  });

  it('is undefined when the body has no code', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse({ detail: 'Old style' }, 400));
    const err = (await deviceApi.getAll().catch((e: unknown) => e)) as ApiError;
    expect(err.code).toBeUndefined();
    expect(err.message).toBe('Old style');
  });

  it('ignores a code that is not a non-empty string', () => {
    expect(new ApiError('x', 500, { code: 42 }).code).toBeUndefined();
    expect(new ApiError('x', 500, { code: '' }).code).toBeUndefined();
    expect(new ApiError('x', 500, 'plain text').code).toBeUndefined();
    expect(new ApiError('x', 500, null).code).toBeUndefined();
    expect(new ApiError('x', 429, { code: 'tool_busy' }).code).toBe('tool_busy');
  });
});
