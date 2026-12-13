// preferencesApi - thin wrappers around the user view preferences
// endpoints.  All four operations mirror the exact paths shipped in main.py.
//
// Endpoints consumed:
//   GET    /me/preferences          -> UserViewPreference[]
//   GET    /me/preferences/{kind}   -> UserViewPreference  (404 when absent)
//   PUT    /me/preferences/{kind}   -> UserViewPreference  (200 or 201)
//   DELETE /me/preferences/{kind}   -> 204
//
// kind constraint: ^[a-z0-9_-]{1,64}$  (enforced on the backend; the frontend
// only uses the three well-known values declared in PREFERENCE_KINDS below).

import { ApiError } from './api';
import { getCsrfToken } from './authStore';

const API_BASE_URL = import.meta.env.VITE_API_URL || '';

const CSRF_METHODS = new Set(['PUT', 'DELETE']);

async function prefRequest<T>(
  path: string,
  method: string,
  body?: unknown,
): Promise<T> {
  const headers: Record<string, string> = {};

  if (CSRF_METHODS.has(method)) {
    const csrf = getCsrfToken();
    if (csrf) {
      headers['X-CSRF-Token'] = csrf;
    }
  }

  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    credentials: 'include',
  });

  if (response.status === 204) {
    return undefined as unknown as T;
  }

  const contentType = response.headers.get('content-type') || '';
  const isJson = contentType.includes('application/json');
  let parsed: unknown;
  try {
    parsed = isJson ? await response.json() : await response.text();
  } catch {
    parsed = null;
  }

  if (!response.ok) {
    const detail =
      parsed &&
      typeof parsed === 'object' &&
      'detail' in (parsed as object) &&
      typeof (parsed as Record<string, unknown>).detail === 'string'
        ? (parsed as Record<string, unknown>).detail as string
        : `Request failed with status ${response.status}`;
    throw new ApiError(detail, response.status, parsed);
  }

  return parsed as T;
}

export interface PrefRow {
  kind: string;
  value: unknown;
  updated_at: string;
}

export const preferencesApi = {
  /** GET /me/preferences - all preference rows for the current user. */
  listAll: (): Promise<PrefRow[]> =>
    prefRequest<PrefRow[]>('/me/preferences', 'GET'),

  /**
   * GET /me/preferences/{kind} - single row.
   * Returns null when the backend responds 404 (preference not yet saved).
   */
  get: async (kind: string): Promise<PrefRow | null> => {
    try {
      return await prefRequest<PrefRow>(`/me/preferences/${kind}`, 'GET');
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) return null;
      throw err;
    }
  },

  /** PUT /me/preferences/{kind} - upsert. Returns the saved row (200 or 201). */
  put: (kind: string, value: unknown): Promise<PrefRow> =>
    prefRequest<PrefRow>(`/me/preferences/${kind}`, 'PUT', { value }),

  /** DELETE /me/preferences/{kind} - removes the row (204). */
  delete: (kind: string): Promise<void> =>
    prefRequest<void>(`/me/preferences/${kind}`, 'DELETE'),
};

// The three well-known preference keys and their legacy localStorage keys for
// the seamless migration path in usePreference.
export const PREFERENCE_KINDS = {
  topology_bookmarks: 'netmapper.topology.bookmarks',
  device_tags: 'netmapper.device_tags',
  dashboard_layout: 'netmapper.dashboard_order',
  settings_active_tab: 'netmapper.settings_active_tab',
} as const;

export type PreferenceKind = keyof typeof PREFERENCE_KINDS;
