// Alerts page: viewers see only what they can run.
//   - A viewer (no alerts:acknowledge, no alerts:write, not admin) sees no
//     Acknowledge or Delete buttons and no Deliveries column (admin-only API).
//   - An admin sees all of them.

import { render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// The page passes GridToolbar as a slot; the stub ignores slots.
vi.mock('@mui/x-data-grid', async () => ({
  ...(await import('../test/dataGridStub')),
  GridToolbar: () => null,
}));

vi.mock('../services/api', () => ({
  alertApi: {
    getAll: vi.fn().mockResolvedValue([]),
    acknowledge: vi.fn().mockResolvedValue({}),
    delete: vi.fn().mockResolvedValue({}),
    getDeliveries: vi.fn().mockResolvedValue([]),
  },
  notificationChannelApi: {
    getAll: vi.fn().mockResolvedValue([]),
  },
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

import { Alerts } from './Alerts';
import { usePolling } from '../hooks/usePolling';
import { ADMIN, OPERATOR, VIEWER, asUser } from '../test/permissions';

const ALERT = {
  id: 1,
  alert_rule_id: null,
  device_id: null,
  alert_type: 'device.offline',
  severity: 'warning',
  title: 'Device went offline',
  message: 'Something happened',
  context: null,
  is_acknowledged: false,
  acknowledged_at: null,
  acknowledged_by: null,
  created_at: new Date().toISOString(),
};

beforeEach(() => {
  vi.mocked(usePolling).mockReturnValue({
    data: [ALERT],
    loading: false,
    error: null,
    refetch: vi.fn(),
  } as ReturnType<typeof usePolling>);
});

afterEach(() => {
  vi.clearAllMocks();
});

describe('<Alerts /> - permissions', () => {
  it('shows a viewer the alert without acknowledge, delete or deliveries', () => {
    render(<Alerts />, { wrapper: asUser(VIEWER) });
    expect(screen.getByText('Device went offline')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /acknowledge alert/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /delete alert/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /view delivery attempts/i })).not.toBeInTheDocument();
  });

  it('lets an operator acknowledge but not delete', () => {
    render(<Alerts />, { wrapper: asUser(OPERATOR) });
    expect(screen.getByRole('button', { name: /acknowledge alert/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /delete alert/i })).not.toBeInTheDocument();
  });

  it('shows an admin acknowledge, delete and deliveries', () => {
    render(<Alerts />, { wrapper: asUser(ADMIN) });
    expect(screen.getByRole('button', { name: /acknowledge alert/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /delete alert/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /view delivery attempts/i })).toBeInTheDocument();
  });
});

describe('<Alerts /> - empty state', () => {
  beforeEach(() => {
    vi.mocked(usePolling).mockReturnValue({
      data: [],
      loading: false,
      error: null,
      refetch: vi.fn(),
    } as ReturnType<typeof usePolling>);
  });

  it('links an admin to the alert rules', () => {
    render(<Alerts />, { wrapper: asUser(ADMIN) });
    expect(screen.getByTestId('empty-drawing-alerts')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Review alert rules' })).toHaveAttribute(
      'href',
      '#/alerting-settings'
    );
  });

  it('gives a viewer the sentence without the link', () => {
    render(<Alerts />, { wrapper: asUser(VIEWER) });
    expect(screen.getByText(/your network is quiet/i)).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Review alert rules' })).not.toBeInTheDocument();
  });
});
