// Alerts page: print view and phone layout.
//   - Print: `beforeprint` mounts a plain table with every alert of the
//     current filter (not one 25-row grid page), newest first, with the
//     "why" column when an alert has a reason. The grid is marked no-print.
//   - Phone (useMediaQuery mocked to true): one card per alert with the
//     severity word, title, object, time and "why" line; actions are named
//     buttons that work from the keyboard. No DataGrid.

import { act, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AppAlert } from '../types';

const media = vi.hoisted(() => ({ phone: false }));

vi.mock('@mui/material', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mui/material')>()),
  useMediaQuery: () => media.phone,
}));

vi.mock('@mui/x-data-grid', async () => ({
  ...(await import('../test/dataGridStub')),
  GridToolbar: () => null,
}));

const { mockAck } = vi.hoisted(() => ({ mockAck: vi.fn().mockResolvedValue({}) }));

vi.mock('../services/api', () => ({
  alertApi: {
    getAll: vi.fn().mockResolvedValue([]),
    acknowledge: mockAck,
    delete: vi.fn().mockResolvedValue({}),
    getDeliveries: vi.fn().mockResolvedValue([]),
  },
  notificationChannelApi: { getAll: vi.fn().mockResolvedValue([]) },
}));

vi.mock('../hooks/usePolling', () => ({ usePolling: vi.fn() }));

import { Alerts } from './Alerts';
import { usePolling } from '../hooks/usePolling';
import { OPERATOR, asUser } from '../test/permissions';

const SEVERITIES = ['info', 'warning', 'critical'];

function makeAlerts(n: number): AppAlert[] {
  return Array.from({ length: n }, (_, i) => ({
    id: i + 1,
    alert_rule_id: null,
    device_id: 100 + i,
    alert_type: 'device.offline',
    severity: SEVERITIES[i % 3],
    title: `Alert ${i + 1}`,
    message: `Message ${i + 1}`,
    context: i === 2 ? { hostname: 'printer-3', why: 'Not seen for 2 scans' } : null,
    is_acknowledged: false,
    acknowledged_at: null,
    acknowledged_by: null,
    // Alert 1 is the oldest, so newest first starts with the last one.
    created_at: new Date(Date.UTC(2026, 11, 1, 0, i)).toISOString(),
  }));
}

function withAlerts(alerts: AppAlert[]) {
  vi.mocked(usePolling).mockReturnValue({
    data: alerts,
    loading: false,
    error: null,
    refetch: vi.fn(),
  } as ReturnType<typeof usePolling>);
}

const printStart = () => act(() => void window.dispatchEvent(new Event('beforeprint')));
const printEnd = () => act(() => void window.dispatchEvent(new Event('afterprint')));

afterEach(() => {
  media.phone = false;
  vi.clearAllMocks();
});

describe('<Alerts /> print view', () => {
  beforeEach(() => withAlerts(makeAlerts(60)));

  it('prints every alert of the filter, newest first, and hides the grid', () => {
    render(<Alerts />, { wrapper: asUser(OPERATOR) });
    expect(screen.queryByTestId('alerts-print-table')).toBeNull();
    // On paper the grid gives way to the plain table.
    expect(screen.getByLabelText('Alerts list')).toHaveAttribute('data-no-print', 'true');

    printStart();
    const table = within(screen.getByTestId('alerts-print-table')).getByRole('table', {
      name: 'Alerts (all)',
    });
    const rows = within(table).getAllByRole('row');
    expect(rows).toHaveLength(61);
    expect(rows[1]).toHaveTextContent('Alert 60');
    // The "why" column appears because alert 3 has a reason.
    expect(within(table).getByRole('columnheader', { name: 'Why' })).toBeInTheDocument();
    expect(within(table).getByText('Not seen for 2 scans')).toBeInTheDocument();
    expect(within(table).getByText('printer-3')).toBeInTheDocument();
    printEnd();
  });

  it('prints only the alerts of the severity filter', async () => {
    const user = userEvent.setup();
    render(<Alerts />, { wrapper: asUser(OPERATOR) });
    await user.click(screen.getByRole('button', { name: 'critical' }));
    printStart();
    const table = within(screen.getByTestId('alerts-print-table')).getByRole('table', {
      name: 'Alerts (filter: severity critical)',
    });
    expect(within(table).getAllByRole('row')).toHaveLength(21);
    expect(within(table).queryByText('Warning')).toBeNull();
    printEnd();
  });

  it('has a Print button that opens the print dialog', async () => {
    const print = vi.spyOn(window, 'print').mockImplementation(() => {});
    const user = userEvent.setup();
    render(<Alerts />, { wrapper: asUser(OPERATOR) });
    const button = screen.getByRole('button', { name: 'Print' });
    expect(button).toHaveAttribute('data-no-print', 'true');
    await user.click(button);
    expect(print).toHaveBeenCalledTimes(1);
    print.mockRestore();
  });
});

describe('<Alerts /> at phone width', () => {
  beforeEach(() => {
    media.phone = true;
    withAlerts(makeAlerts(3));
  });

  it('shows one card per alert in place of the DataGrid', () => {
    render(<Alerts />, { wrapper: asUser(OPERATOR) });
    expect(screen.getByTestId('alert-card-list')).toBeInTheDocument();
    expect(screen.queryByRole('grid')).toBeNull();
    const cards = screen.getAllByTestId('alert-card');
    expect(cards).toHaveLength(3);

    // Newest first: alert 3 has the hostname and the "why" line.
    const first = cards[0];
    expect(within(first).getByRole('heading', { name: 'Alert 3' })).toBeInTheDocument();
    expect(within(first).getByText('Critical')).toBeInTheDocument();
    expect(within(first).getByTestId('severity-critical').querySelector('svg')).not.toBeNull();
    expect(within(first).getByText('printer-3')).toBeInTheDocument();
    expect(within(first).getByTestId('alert-card-why')).toHaveTextContent('Why: Not seen for 2 scans');
    // A card without a hostname names the device.
    expect(within(cards[1]).getByText('Device #101')).toBeInTheDocument();
  });

  it('names each card by its title and each action by the alert', () => {
    render(<Alerts />, { wrapper: asUser(OPERATOR) });
    expect(screen.getByRole('listitem', { name: 'Alert 3' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Acknowledge Alert 3' })).toBeInTheDocument();
    // The operator cannot delete or see deliveries.
    expect(screen.queryByRole('button', { name: /^Delete / })).toBeNull();
    expect(screen.queryByRole('button', { name: /^Deliveries / })).toBeNull();
  });

  it('acknowledges from the keyboard', async () => {
    const user = userEvent.setup();
    render(<Alerts />, { wrapper: asUser(OPERATOR) });
    const ack = screen.getByRole('button', { name: 'Acknowledge Alert 3' });
    ack.focus();
    expect(ack).toHaveFocus();
    await user.keyboard('{Enter}');
    expect(mockAck).toHaveBeenCalledWith(3, 'web-ui');
  });

  it('shows the shared empty state when there are no alerts', () => {
    withAlerts([]);
    render(<Alerts />, { wrapper: asUser(OPERATOR) });
    expect(screen.queryByTestId('alert-card-list')).toBeNull();
    expect(screen.getByTestId('empty-drawing-alerts')).toBeInTheDocument();
    expect(screen.getByText(/your network is quiet/i)).toBeInTheDocument();
  });
});
