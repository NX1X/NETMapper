// The phone card shows the same "why" summary as the Why panel.

import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { AlertCardList } from './AlertCardList';
import type { AppAlert } from '../types';

const alert: AppAlert = {
  id: 5,
  alert_rule_id: null,
  device_id: null,
  alert_type: 'anomaly',
  severity: 'warning',
  title: 'Anomaly score: ewma',
  message: 'm',
  context: { scorer: 'ewma' },
  is_acknowledged: false,
  acknowledged_at: null,
  acknowledged_by: null,
  created_at: '2026-12-21T07:00:00Z',
  why: {
    version: 1,
    summary: 'EWMA drift on switch core-1: expected 7 to 13 devices, saw 22 (score 3.4).',
    source: 'anomaly_scoring',
    rule: null,
    condition: null,
    threshold: 2,
    observed: 3.4,
    unit: null,
    window: null,
    target: { type: 'switch', id: 4, name: 'core-1', port: null },
    started_at: null,
    model: null,
  },
};

describe('<AlertCardList /> why line', () => {
  it('shows why.summary from the API', () => {
    render(
      <AlertCardList
        alerts={[alert]}
        canAck={false}
        canDelete={false}
        showDeliveries={false}
        onAcknowledge={vi.fn()}
        onDelete={vi.fn()}
        onDeliveries={vi.fn()}
      />
    );
    expect(screen.getByTestId('alert-card-why')).toHaveTextContent(
      'Why: EWMA drift on switch core-1: expected 7 to 13 devices, saw 22 (score 3.4).'
    );
  });
});
