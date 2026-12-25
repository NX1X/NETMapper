// Low-level HTTP client shared by services/api.ts and edition modules.
// Same-origin fetch with credentials, CSRF header on mutations, JSON-only 2xx
// guard, and auth / permission notifications on 401 / 403.
import {
  getCsrfToken,
  notifyAuthChanged,
  notifyPermissionError,
} from './authStore';

export const API_BASE_URL = import.meta.env.VITE_API_URL || '';

// ApiError surfaces non-2xx responses in a shape callers already expect:
// `err instanceof Error` is true (so `.message` works in catch blocks
// like usePolling's), and `.status` lets the few callers that care about
// the HTTP code (e.g. Login.tsx checking for 401) read it without
// reaching for an axios-only field. `.code` is the stable machine error
// code of the backend body (`{"detail": ..., "code": "not_found"}`), or
// undefined when the body has none (older backend, non-JSON response).
export class ApiError extends Error {
  status: number;
  data: unknown;
  code?: string;

  constructor(message: string, status: number, data: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.data = data;
    this.code = extractCode(data);
  }
}

// Read the `code` string of an error body; undefined when it is missing.
function extractCode(data: unknown): string | undefined {
  if (data && typeof data === 'object' && 'code' in data) {
    const code = (data as { code?: unknown }).code;
    if (typeof code === 'string' && code !== '') return code;
  }
  return undefined;
}

type QueryParamValue = string | number | boolean | null | undefined;

interface RequestOptions {
  method?: string;
  body?: unknown;
  // rawBody bypasses JSON.stringify - use for CSV/YAML/plain-text payloads
  // where the caller has already serialised the content and controls the
  // Content-Type header directly.
  rawBody?: string;
  params?: Record<string, QueryParamValue>;
  headers?: Record<string, string>;
  // Optional AbortSignal forwarded to fetch() so callers can cancel
  // in-flight requests on component unmount or polling tick cleanup.
  signal?: AbortSignal;
}

// HTTP methods that mutate state and therefore require CSRF protection.
const CSRF_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export const buildUrl = (
  path: string,
  params?: Record<string, QueryParamValue>
): string => {
  const base = `${API_BASE_URL}${path}`;
  if (!params) return base;
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null) continue;
    search.append(key, String(value));
  }
  const qs = search.toString();
  return qs ? `${base}?${qs}` : base;
};

const extractDetail = (data: unknown, fallback: string): string => {
  if (data && typeof data === 'object' && 'detail' in data) {
    const detail = (data as { detail?: unknown }).detail;
    if (typeof detail === 'string') return detail;
  }
  return fallback;
};

export const request = async <T>(
  path: string,
  options: RequestOptions = {}
): Promise<T> => {
  const { method = 'GET', body, rawBody, params, headers = {}, signal } = options;

  const finalHeaders: Record<string, string> = { ...headers };

  // C2: inject X-CSRF-Token on all mutating requests so the backend's
  // require_csrf dependency can validate the double-submit cookie pattern.
  // If the CSRF cookie is missing (logged out / fresh page before login),
  // we still send the request; the backend will return 401/403 and the
  // error handlers below surface it.
  if (CSRF_METHODS.has(method.toUpperCase())) {
    const csrf = getCsrfToken();
    if (csrf) {
      finalHeaders['X-CSRF-Token'] = csrf;
    }
  }

  let payload: BodyInit | undefined;
  if (rawBody !== undefined) {
    // Caller owns the serialisation and Content-Type header (e.g. CSV/YAML).
    payload = rawBody;
  } else if (body !== undefined && body !== null) {
    payload = JSON.stringify(body);
    if (!finalHeaders['Content-Type']) {
      finalHeaders['Content-Type'] = 'application/json';
    }
  }

  const response = await fetch(buildUrl(path, params), {
    method,
    headers: finalHeaders,
    body: payload,
    // C2: credentials:'include' sends the HttpOnly access_token cookie and
    // the csrf_token cookie on every request to same-origin (or proxied)
    // endpoints. Required for cookie-based auth.
    credentials: 'include',
    // Forward optional AbortSignal so polling hooks can cancel
    // in-flight fetches on cleanup.
    signal: signal ?? undefined,
  });

  // Parse the body once - JSON when the server says JSON, text otherwise.
  const contentType = response.headers.get('content-type') || '';
  const isJson = contentType.includes('application/json');
  let parsed: unknown = null;
  if (response.status !== 204) {
    try {
      parsed = isJson ? await response.json() : await response.text();
    } catch {
      parsed = null;
    }
  }

  // If the server returned 2xx but with a non-JSON body, this is almost
  // always a misrouted request - e.g. the frontend's nginx fell through to
  // index.html for an API path it forgot to proxy. Without this guard the
  // raw HTML string flows into typed callers (usePolling<T[]>, setState<T>)
  // and breaks downstream (DataGrid iterating the string char-by-char,
  // page renders crashing on undefined fields). Fail loudly here so the
  // misconfig is visible in the network panel instead of as a confusing
  // render-time error far from the cause. 204 No Content is exempt.
  if (response.ok && !isJson && response.status !== 204) {
    throw new ApiError(
      `Expected JSON response from ${path} but got ${contentType || 'no content-type'} (status ${response.status}). This usually means the request was misrouted - check the reverse-proxy / nginx config.`,
      response.status,
      parsed,
    );
  }

  if (!response.ok) {
    // Mirror the previous axios interceptor behaviour: 401 forces a logout
    // (notifyAuthChanged fires, App.tsx gates back to Login); 403 is
    // non-fatal, surface a permission notice.
    if (response.status === 401) {
      notifyAuthChanged();
    } else if (response.status === 403) {
      notifyPermissionError(
        extractDetail(parsed, 'You do not have permission to perform this action.')
      );
    }
    const message = extractDetail(parsed, `Request failed with status ${response.status}`);
    throw new ApiError(message, response.status, parsed);
  }

  return parsed as T;
};
