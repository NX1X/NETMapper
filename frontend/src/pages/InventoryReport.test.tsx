// Inventory report: one page with the counts, the switch list, the last
// scan time and the open alerts. The tables show on screen as on paper.
//   - The summary has the device and switch counts, the last scan and the
//     open alerts by severity.
//   - Switches are listed by name, IP in the mono face.
//   - Only open (not acknowledged) alerts are listed, newest first, with a
//     note when more than 25 are open.
//   - Back and Print buttons have accessible names.

import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AppAlert, DashboardStats, Switch } from '../types';

vi.mock('../services/api', () => ({
  deviceApi: { getStats: vi.fn() },
  switchApi: { getAll: vi.fn() },
  alertApi: { getAll: vi.fn() },
}));

vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => ({ profile: { name: 'Example Org' } }),
}));

vi.mock('../hooks/usePolling', () => ({ usePolling: vi.fn() }));

import { InventoryReport } from './InventoryReport';
import { usePolling } from '../hooks/usePolling';
import { alertApi, deviceApi, switchApi } from '../services/api';
import { MONO_CLASS } from '../theme/tokens';

const STATS: DashboardStats = {
  totalDevices: 120,
  activeDevices: 100,
  inactiveDevices: 20,
  totalSwitches: 2,
  activeSwitches: 1,
  lastScanTime: '2026-12-24T10:00:00Z',
  topVendors: [],
  devicesPerVlan: [],
  osFamilies: [],
};

const sw = (id: number, name: string, ip: string): Switch => ({
  id,
  name,
  ip_address: ip,
  username: 'admin',
  device_type: 'cisco_ios',
  port: 22,
  is_active: true,
  last_scan: null,
  auth_method: 'password',
  has_ssh_key: false,
  status: 'online',
  ssh_host_key_status: 'trusted',
});

const SWITCHES = [sw(1, 'zeta-sw', '10.0.0.2'), sw(2, 'alpha-sw', '10.0.0.1')];

function makeAlerts(open: number, acked: number): AppAlert[] {
  const all: AppAlert[] = [];
  for (let i = 0; i < open + acked; i++) {
    all.push({
      id: i + 1,
      alert_rule_id: null,
      device_id: null,
      alert_type: 'device.new',
      severity: i % 2 === 0 ? 'critical' : 'info',
      title: `Alert ${i + 1}`,
      message: '',
      context: null,
      is_acknowledged: i >= open,
      acknowledged_at: null,
      acknowledged_by: null,
      created_at: new Date(Date.UTC(2026, 11, 1, 0, i)).toISOString(),
    });
  }
  return all;
}

function withData(alerts: AppAlert[]) {
  vi.mocked(usePolling).mockImplementation((fn: unknown) => {
    const data =
      fn === deviceApi.getStats ? STATS : fn === switchApi.getAll ? SWITCHES : fn === alertApi.getAll ? alerts : null;
    return { data, loading: false, error: null, refetch: vi.fn() } as ReturnType<typeof usePolling>;
  });
}

afterEach(() => vi.clearAllMocks());

describe('<InventoryReport />', () => {
  beforeEach(() => withData(makeAlerts(3, 2)));

  it('shows the counts, the last scan and the open alerts by severity', () => {
    render(<InventoryReport />);
    expect(screen.getByRole('heading', { level: 1, name: 'Inventory report' })).toBeInTheDocument();
    expect(screen.getByTestId('report-meta')).toHaveTextContent(/^Example Org\. Generated .+\.$/);
    const summary = screen.getByRole('table', { name: 'Summary' });
    expect(within(summary).getByRole('row', { name: /^Devices 120$/ })).toBeInTheDocument();
    expect(within(summary).getByRole('row', { name: /Switches \(active \/ total\) 1 \/ 2/ })).toBeInTheDocument();
    expect(within(summary).getByRole('row', { name: /Last scan/ })).not.toHaveTextContent('Never');
    // 3 open alerts: ids 1 and 3 critical, id 2 info.
    expect(within(summary).getByRole('row', { name: /Open alerts 3 \(Info 1, Warning 0, Critical 2\)/ })).toBeInTheDocument();
  });

  it('lists the switches by name with the IP in mono', () => {
    render(<InventoryReport />);
    const table = screen.getByRole('table', { name: 'Switches' });
    const rows = within(table).getAllByRole('row');
    expect(rows[1]).toHaveTextContent('alpha-sw');
    expect(rows[2]).toHaveTextContent('zeta-sw');
    expect(within(rows[1]).getByText('10.0.0.1')).toHaveClass(MONO_CLASS);
    expect(within(rows[1]).getByText('Trusted')).toBeInTheDocument();
  });

  it('lists only open alerts, newest first', () => {
    render(<InventoryReport />);
    const table = screen.getByRole('table', { name: 'Open alerts, newest first' });
    const rows = within(table).getAllByRole('row');
    expect(rows).toHaveLength(4);
    expect(rows[1]).toHaveTextContent('Alert 3');
    expect(within(table).queryByText('Alert 4')).toBeNull();
  });

  it('caps the alert list at 25 with a note', () => {
    withData(makeAlerts(30, 0));
    render(<InventoryReport />);
    const wrap = screen.getByTestId('report-alerts');
    expect(within(wrap).getAllByRole('row')).toHaveLength(26);
    expect(wrap).toHaveTextContent('Showing the first 25 of 30 rows. 5 rows are left out. The Alerts page lists all of them.');
  });

  it('has named Back and Print buttons', async () => {
    const onBack = vi.fn();
    const print = vi.spyOn(window, 'print').mockImplementation(() => {});
    const user = userEvent.setup();
    render(<InventoryReport onBack={onBack} />);
    await user.click(screen.getByRole('button', { name: 'Print report' }));
    expect(print).toHaveBeenCalledTimes(1);
    await user.click(screen.getByRole('button', { name: 'Back to the Dashboard' }));
    expect(onBack).toHaveBeenCalled();
    print.mockRestore();
  });
});
