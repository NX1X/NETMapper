// alertWhy: the phone cards, the printed alert table and the inventory
// report show the same summary as the Why panel.

import { describe, expect, it } from 'vitest';
import { alertWhy } from './alertText';
import type { AppAlert, AlertWhy } from '../types';

const base: AppAlert = {
  id: 1,
  alert_rule_id: null,
  device_id: null,
  alert_type: 'anomaly',
  severity: 'warning',
  title: 't',
  message: 'm',
  context: null,
  is_acknowledged: false,
  acknowledged_at: null,
  acknowledged_by: null,
  created_at: '2026-12-21T07:00:00Z',
};

const why = (summary: string): AlertWhy => ({
  version: 1,
  summary,
  source: 'anomaly_scoring',
  rule: null,
  condition: null,
  threshold: null,
  observed: null,
  unit: null,
  window: null,
  target: null,
  started_at: null,
  model: null,
});

describe('alertWhy', () => {
  it('uses the summary of the API why object', () => {
    expect(alertWhy({ ...base, why: why('EWMA drift on switch core-1.') })).toBe(
      'EWMA drift on switch core-1.'
    );
  });

  it('falls back to the why object or string in the context', () => {
    expect(alertWhy({ ...base, context: { why: { summary: 'From context' } } })).toBe(
      'From context'
    );
    expect(alertWhy({ ...base, context: { why: 'Not seen for 2 scans' } })).toBe(
      'Not seen for 2 scans'
    );
  });

  it('returns null without a reason', () => {
    expect(alertWhy({ ...base, why: null })).toBeNull();
    expect(alertWhy({ ...base, why: why('  ') })).toBeNull();
  });
});
