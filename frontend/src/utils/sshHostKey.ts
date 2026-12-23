// Shared text and error mapping for the SSH host key UI (panel, alert,
// switches table, DHCP sources). Kept out of the component files so they
// export components only.

import type { SshHostKeyStatus } from '../types';

/**
 * The fields of an ApiError this module reads. Checked by shape rather than
 * instanceof, so a test that mocks services/api with its own ApiError class
 * still gets the same messages.
 */
type ApiErrorLike = Error & { status: number; data: unknown };

function asApiError(err: unknown): ApiErrorLike | null {
  if (err instanceof Error && typeof (err as Partial<ApiErrorLike>).status === 'number') {
    return err as ApiErrorLike;
  }
  return null;
}

export const SSH_HOST_KEY_PANEL_ID = 'ssh-host-key';

export const STATUS_LABEL: Record<SshHostKeyStatus, string> = {
  none: 'No key stored',
  trusted: 'Trusted',
  changed: 'Key changed',
  unknown: 'Not trusted yet',
  not_applicable: 'Not used (no SSH)',
};

export const STATUS_COLOR: Record<
  SshHostKeyStatus,
  'default' | 'success' | 'error' | 'warning'
> = {
  none: 'default',
  trusted: 'success',
  changed: 'error',
  unknown: 'warning',
  not_applicable: 'default',
};

export const TRUST_SOURCE_LABEL: Record<string, string> = {
  first_use: 'Trusted on first use',
  admin: 'Trusted by an admin',
  import: 'Imported',
};

/** One-paragraph explanation of a host key error code, for alerts and tooltips. */
export function hostKeyErrorText(code: string, fallback?: string | null): string {
  switch (code) {
    case 'ssh_host_key_changed':
      return (
        'The SSH host key of this device changed, so NETMapper refused the ' +
        'connection and sent no credentials. A replaced device or a firmware ' +
        'update can change the key, but so can someone between NETMapper and ' +
        'the device. Check the key before you trust it.'
      );
    case 'ssh_host_key_unknown':
      return (
        'No SSH host key is trusted for this device yet, and the host key ' +
        'policy is strict. NETMapper refused the connection and sent no ' +
        'credentials. Check the key, then trust it.'
      );
    case 'ssh_host_key_store_unavailable':
      return (
        'NETMapper could not read or write its SSH host key store, so it did ' +
        'not connect. Check the database and the backend log.'
      );
    default:
      return fallback || 'The SSH host key check refused the connection.';
  }
}

/** The detail of an ApiError body: a string, or the message of an object detail. */
function detailMessage(err: ApiErrorLike): string | null {
  const data = err.data;
  if (data && typeof data === 'object' && 'detail' in data) {
    const detail = (data as { detail?: unknown }).detail;
    if (typeof detail === 'string') return detail;
    if (detail && typeof detail === 'object' && 'message' in detail) {
      const message = (detail as { message?: unknown }).message;
      if (typeof message === 'string') return message;
    }
  }
  return null;
}

/** The current pending fingerprint from a 409 ssh_host_key_pending_changed body. */
export function pendingFingerprintFrom(error: unknown): string | null {
  const err = asApiError(error);
  if (!err || err.status !== 409) return null;
  const data = err.data;
  if (!data || typeof data !== 'object' || !('detail' in data)) return null;
  const detail = (data as { detail?: unknown }).detail;
  if (!detail || typeof detail !== 'object') return null;
  const fp = (detail as { pending_fingerprint?: unknown }).pending_fingerprint;
  return typeof fp === 'string' ? fp : null;
}

/** A clear message for a failed host key action (load, trust, forget, fetch). */
export function hostKeyActionError(error: unknown): string {
  const err = asApiError(error);
  if (!err) {
    return error instanceof Error ? error.message : 'The request failed.';
  }
  const detail = detailMessage(err);
  switch (err.status) {
    case 403:
      return (
        'You do not have permission for this. Managing SSH host keys needs ' +
        'the ssh_host_keys:manage permission.'
      );
    case 404:
      return detail || 'The stored key no longer exists. Reload the page.';
    case 409: {
      const fp = pendingFingerprintFrom(err);
      const base =
        detail ||
        'The pending key is not the one you confirmed. It may have changed again.';
      return fp ? `${base} The device now presents ${fp}.` : base;
    }
    case 422:
      return detail || 'There is nothing to do for this key.';
    case 502:
      return `NETMapper could not read the key. ${detail || 'The connection failed.'}`;
    case 504:
      return detail || 'The device did not answer in time.';
    default:
      return detail || err.message;
  }
}
