// Auth state store.
//
// C2: switched from localStorage Bearer token to HttpOnly cookie auth.
// The access_token cookie is HttpOnly (JS cannot read it), so the frontend
// tracks auth state as a boolean derived from the last /auth/me outcome.
// The csrf_token cookie IS readable by JS (not HttpOnly) so we expose
// getCsrfToken() for the api.ts CSRF injection.
//
// Kept separate from services/api.ts so the fetch interceptors and React
// components share one source of truth without a circular dependency.

type AuthListener = () => void;
type PermissionListener = (message: string) => void;

const authListeners = new Set<AuthListener>();
const permissionListeners = new Set<PermissionListener>();

// ---------------------------------------------------------------------------
// CSRF cookie reader
// ---------------------------------------------------------------------------

// Read the csrf_token cookie value (set by the backend on login; readable by
// JS because it is NOT HttpOnly). Returns null when not present (logged-out
// state or a dev environment that has not yet issued the cookie).
export function getCsrfToken(): string | null {
  const match = document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : null;
}

// ---------------------------------------------------------------------------
// Auth-changed notifications
// ---------------------------------------------------------------------------

// Subscribe to auth state changes (login or forced logout via 401 interceptor).
// Returns an unsubscribe function.
export const subscribeAuth = (listener: AuthListener): (() => void) => {
  authListeners.add(listener);
  return () => {
    authListeners.delete(listener);
  };
};

// Notify all auth subscribers (called by api.ts on 401 so App.tsx flips back
// to Login without needing to pass callbacks through the fetch layer).
export const notifyAuthChanged = (): void => {
  authListeners.forEach((listener) => listener());
};

// ---------------------------------------------------------------------------
// Permission-error notifications (403, non-fatal)
// ---------------------------------------------------------------------------

export const subscribePermissionError = (
  listener: PermissionListener
): (() => void) => {
  permissionListeners.add(listener);
  return () => {
    permissionListeners.delete(listener);
  };
};

// Called by api.ts on a 403: the user is authenticated but not allowed.
// Non-fatal - we do NOT clear cookies or auth state.
export const notifyPermissionError = (message: string): void => {
  permissionListeners.forEach((listener) => listener(message));
};
