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

/** The summary of a `why` value: the object's `summary`, or a plain string. */
function whySummary(value: unknown): string | null {
  if (typeof value === 'string') return value.trim() || null;
  if (value && typeof value === 'object') {
    const summary = (value as { summary?: unknown }).summary;
    if (typeof summary === 'string' && summary.trim() !== '') return summary.trim();
  }
  return null;
}

/**
 * The one-line reason of the alert: `why.summary` from the API (the same
 * text as the Why panel), else `why` in its context. Null when there is none.
 */
export function alertWhy(alert: AppAlert): string | null {
  return whySummary(alert.why) ?? whySummary(alert.context?.why);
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
