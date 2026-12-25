// Alerts page: the "Why" panel, the "New" marks and the ?new=1 filter.

import { act, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Alerts } from './Alerts';
import { setVisitState } from '../hooks/useLastVisit';
import type { AppAlert, VisitState } from '../types';

vi.mock('../services/api', () => ({
  alertApi: {
    getAll: vi.fn().mockResolvedValue([]),
    acknowledge: vi.fn().mockResolvedValue({}),
    delete: vi.fn().mockResolvedValue({}),
    getDeliveries: vi.fn().mockResolvedValue([]),
  },
  notificationChannelApi: { getAll: vi.fn().mockResolvedValue([]) },
  visitApi: { record: vi.fn(), markSeen: vi.fn() },
}));

vi.mock('../hooks/usePolling', () => ({ usePolling: vi.fn() }));

import { usePolling } from '../hooks/usePolling';

const PREVIOUS = '2026-12-20T08:00:00Z';

const visit = (): VisitState => ({
  previous_visit_at: PREVIOUS,
  last_seen_at: '2026-12-21T08:00:00Z',
  new_visit: true,
  summary: {
    since: PREVIOUS,
    devices_new: 0,
    alerts_new: 1,
    alerts_resolved: 0,
    switches_changed: 0,
    switch_ids_changed: [],
    scans_finished: 0,
  },
});

const base: AppAlert = {
  id: 1,
  alert_rule_id: null,
  device_id: null,
  alert_type: 'anomaly',
  severity: 'warning',
  title: 'Anomaly score: ewma',
  message: 'Statistical anomaly detected',
  context: null,
  is_acknowledged: false,
  acknowledged_at: null,
  acknowledged_by: null,
  created_at: '2026-12-21T07:00:00Z',
  why: {
    version: 1,
    summary: 'EWMA drift on switch core-1: expected 7 to 13 devices, saw 22 (score 3.4).',
    source: 'anomaly_scoring',
    rule: null,
    condition: 'The number of devices on the switch moved away from its average',
    threshold: 2,
    observed: 3.4,
    unit: 'standard deviations',
    window: 'last 30 days',
    target: { type: 'switch', id: 4, name: 'core-1', port: null },
    started_at: '2026-12-21T07:00:00Z',
    model: {
      name: 'ewma',
      label: 'EWMA drift',
      reason: 'expected 7 to 13 devices, saw 22 (score 3.4).',
      score: 3.4,
      expected: 10,
      expected_low: 7,
      expected_high: 13,
      actual: 22,
      unit: 'devices',
    },
  },
};

const oldAlert: AppAlert = {
  ...base,
  id: 2,
  title: 'Old alert',
  created_at: '2026-12-01T07:00:00Z',
  why: null,
};

beforeEach(() => {
  vi.mocked(usePolling).mockReturnValue({
    data: [base, oldAlert],
    loading: false,
    error: null,
    refetch: vi.fn(),
  });
  act(() => setVisitState(visit()));
});

afterEach(() => {
  act(() => setVisitState(null));
  window.location.hash = '';
  vi.clearAllMocks();
});

describe('<Alerts /> why and new marks', () => {
  it('marks only alerts created after the previous visit', () => {
    render(<Alerts />);
    const marks = screen.getAllByTestId('new-mark');
    expect(marks).toHaveLength(1);
    const row = marks[0].closest('[role="row"]') as HTMLElement;
    expect(within(row).getByText('Anomaly score: ewma')).toBeInTheDocument();
  });

  it('shows no marks before the visit state is known', () => {
    act(() => setVisitState(null));
    render(<Alerts />);
    expect(screen.queryByTestId('new-mark')).not.toBeInTheDocument();
  });

  it('opens the Why panel with the rule, model range and target link', async () => {
    const user = userEvent.setup();
    render(<Alerts />);
    await user.click(screen.getByRole('button', { name: 'Why did alert 1 fire' }));
    const details = await screen.findByTestId('why-details');
    expect(details).toHaveTextContent('EWMA drift on switch core-1');
    expect(details).toHaveTextContent('7 to 13 devices');
    expect(details).toHaveTextContent('22 devices');
    expect(details).toHaveTextContent('last 30 days');
    const link = within(details).getAllByRole('link', { name: /show devices on this switch/i })[0];
    expect(link).toHaveAttribute('href', '#/devices?switch_id=4');
  });

  it('shows "No details recorded" for an old alert', async () => {
    const user = userEvent.setup();
    render(<Alerts />);
    await user.click(screen.getByRole('button', { name: 'Why did alert 2 fire' }));
    expect(await screen.findByTestId('why-empty')).toHaveTextContent(
      'No details recorded for this alert.'
    );
  });

  it('?new=1 shows only new alerts and the filter can be removed', async () => {
    window.location.hash = '#/alerts?new=1';
    const user = userEvent.setup();
    render(<Alerts />);
    expect(screen.getByTestId('since-filter-banner')).toBeInTheDocument();
    expect(screen.queryByText('Old alert')).not.toBeInTheDocument();
    expect(screen.getByText('Anomaly score: ewma')).toBeInTheDocument();
    const chip = screen.getByRole('button', { name: /remove last visit filter/i });
    await user.click(within(chip).getByTestId('CancelIcon'));
    expect(screen.queryByTestId('since-filter-banner')).not.toBeInTheDocument();
    expect(screen.getByText('Old alert')).toBeInTheDocument();
  });
});
