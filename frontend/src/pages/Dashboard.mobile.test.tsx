// Dashboard at phone width and its print entry points.
//   - Phone (useMediaQuery mocked to true): the KPI tiles sit in a grid of
//     two columns, and each chart collapses to a short list with counts.
//   - Desktop keeps the charts.
//   - The Print button opens the print dialog; the Inventory report button
//     opens the report page. Both have accessible names and are marked
//     no-print.

import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const media = vi.hoisted(() => ({ phone: true }));

vi.mock('@mui/material', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mui/material')>()),
  useMediaQuery: () => media.phone,
}));

vi.mock('../services/preferencesApi', () => ({
  preferencesApi: {
    get: vi.fn().mockResolvedValue(null),
    put: vi.fn().mockResolvedValue({ kind: 'dashboard_layout', value: [], updated_at: '' }),
    delete: vi.fn().mockResolvedValue(undefined),
    listAll: vi.fn().mockResolvedValue([]),
  },
  PREFERENCE_KINDS: {
    topology_bookmarks: 'netmapper.topology.bookmarks',
    device_tags: 'netmapper.device_tags',
    dashboard_layout: 'netmapper.dashboard_order',
  },
}));

const STATS = {
  totalDevices: 120,
  activeDevices: 100,
  inactiveDevices: 20,
  totalSwitches: 4,
  activeSwitches: 3,
  lastScanTime: '2026-12-24T10:00:00Z',
  topVendors: [
    { vendor: 'Cisco', count: 40 },
    { vendor: 'HP', count: 30 },
    { vendor: 'Dell', count: 20 },
    { vendor: 'Apple', count: 10 },
    { vendor: 'Lenovo', count: 8 },
    { vendor: 'Brother', count: 5 },
    { vendor: 'Ubiquiti', count: 4 },
  ],
  devicesPerVlan: [
    { vlan: '10', count: 70 },
    { vlan: '20', count: 50 },
  ],
  osFamilies: [{ os_family: 'windows', count: 60 }],
};

vi.mock('../services/api', () => ({
  deviceApi: { getStats: vi.fn() },
  bootstrapApi: {
    getStatus: vi.fn().mockResolvedValue({
      has_switch: true,
      has_notification_channel: true,
      has_scan_schedule: true,
      has_ai_config: true,
    }),
  },
  auditLogApi: { recent: vi.fn().mockResolvedValue([]) },
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(() => ({ data: STATS, loading: false, error: null, refetch: vi.fn() })),
}));

import { Dashboard } from './Dashboard';
import { markTourSeen } from '../hooks/usePageTours';
import { VIEWER, asUser } from '../test/permissions';

const noop = async () => {};

beforeEach(() => {
  localStorage.clear();
  markTourSeen('dashboard');
});

afterEach(() => {
  media.phone = true;
  vi.clearAllMocks();
});

describe('<Dashboard /> at phone width', () => {
  it('puts the four KPI tiles in one grid', () => {
    render(<Dashboard scanning={false} handleScan={noop} />, { wrapper: asUser(VIEWER) });
    const grid = screen.getByTestId('dashboard-kpi-grid');
    expect(within(grid).getAllByTestId('kpi-value').map((v) => v.textContent)).toEqual([
      '120',
      '100',
      '20',
      '3/4',
    ]);
  });

  it('collapses each chart to a list with counts', () => {
    render(<Dashboard scanning={false} handleScan={noop} />, { wrapper: asUser(VIEWER) });
    expect(screen.queryByRole('img', { name: /bar chart/i })).toBeNull();
    expect(screen.queryByRole('img', { name: /pie chart/i })).toBeNull();

    const vendors = screen.getByRole('list', { name: 'Top vendors by device count' });
    const items = within(vendors).getAllByRole('listitem');
    // The five largest, then "And 2 more."
    expect(items).toHaveLength(5);
    expect(items[0]).toHaveTextContent('Cisco40');
    expect(screen.getByText('And 2 more.')).toBeInTheDocument();

    const vlans = screen.getByRole('list', { name: 'Devices per VLAN' });
    expect(within(vlans).getAllByRole('listitem')[0]).toHaveTextContent('VLAN 1070');
    expect(screen.getByRole('list', { name: 'OS families by device count' })).toBeInTheDocument();
  });
});

describe('<Dashboard /> on desktop', () => {
  it('keeps the charts', () => {
    media.phone = false;
    render(<Dashboard scanning={false} handleScan={noop} />, { wrapper: asUser(VIEWER) });
    expect(screen.getByRole('img', { name: /bar chart: top vendors/i })).toBeInTheDocument();
    expect(screen.queryByTestId('chart-summary')).toBeNull();
  });
});

describe('<Dashboard /> print entry points', () => {
  it('opens the print dialog from the Print button', async () => {
    const print = vi.spyOn(window, 'print').mockImplementation(() => {});
    const user = userEvent.setup();
    render(<Dashboard scanning={false} handleScan={noop} />, { wrapper: asUser(VIEWER) });
    await user.click(screen.getByRole('button', { name: 'Print' }));
    expect(print).toHaveBeenCalledTimes(1);
    print.mockRestore();
  });

  it('opens the inventory report from the keyboard', async () => {
    const onNavigate = vi.fn();
    const user = userEvent.setup();
    render(<Dashboard scanning={false} handleScan={noop} onNavigate={onNavigate} />, {
      wrapper: asUser(VIEWER),
    });
    const report = screen.getByRole('button', { name: 'Inventory report' });
    // The header actions are not printed.
    expect(report.closest('[data-no-print="true"]')).not.toBeNull();
    report.focus();
    await user.keyboard('{Enter}');
    expect(onNavigate).toHaveBeenCalledWith('inventory-report');
  });
});
