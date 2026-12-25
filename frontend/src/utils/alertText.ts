// Plain-text views of an alert, shared by the mobile alert cards, the
// printed alert table and the inventory report.

import type { AppAlert } from '../types';

/** Context keys that name the object of an alert, in order of preference. */
const OBJECT_KEYS = ['hostname', 'switch_name', 'mac_address', 'mac', 'ip_address', 'ip'] as const;

/** What the alert is about: a host, switch, MAC or IP, else the device id or type. */
export function alertObject(alert: AppAlert): string {
  const ctx = alert.context ?? {};
  for (const key of OBJECT_KEYS) {
    const v = ctx[key];
    if (typeof v === 'string' && v.trim() !== '') return v.trim();
  }
  if (alert.device_id != null) return `Device #${alert.device_id}`;
  return alert.alert_type;
}

/**
 * The one-line reason of the alert, if the API sends one (`why` on the
 * alert, or `why` in its context). Null when there is none.
 */
export function alertWhy(alert: AppAlert): string | null {
  const own = (alert as AppAlert & { why?: unknown }).why;
  if (typeof own === 'string' && own.trim() !== '') return own.trim();
  const fromCtx = alert.context?.why;
  if (typeof fromCtx === 'string' && fromCtx.trim() !== '') return fromCtx.trim();
  return null;
}

/** Severity word with a capital first letter: "Critical". */
export function severityLabel(severity: string): string {
  if (!severity) return 'Unknown';
  return severity.charAt(0).toUpperCase() + severity.slice(1);
}

/** Newest first, the default order of the Alerts page. */
export function byNewest(a: AppAlert, b: AppAlert): number {
  return new Date(b.created_at).getTime() - new Date(a.created_at).getTime();
}
