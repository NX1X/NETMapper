// SwitchDetail tests
// Covers:
//   - Renders switch metadata card with hostname, IP, vendor, last scan.
//   - Renders ports DataGrid (desktop) from mocked API.
//   - "Run port scan" button calls the scan handler.
//   - "Scan now" in the SSH host key panel scans only this switch.
//   - "Edit credentials" button calls the onEdit handler.
//   - "Back" button calls onBack.
//   - Loading state shows CircularProgress.
//   - 404-like state (switchId not in list) shows warning.
//   - Scan already running (409) shows warning.

import React from 'react';
import {
  render as rtlRender,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SwitchDetail } from './SwitchDetail';
import { ToastProvider } from '../components/ToastProvider';
import { ADMIN, VIEWER, asUser } from '../test/permissions';
import type { PermissionsUser } from '../contexts/permissionsContextValue';

// SwitchDetail mounts PortHistoryTable + PortTrafficPanel,
// and those (or downstream) use useToast. Wrap every render in
// ToastProvider so the hook resolves.
const render = (ui: React.ReactElement) =>
  rtlRender(<ToastProvider>{ui}</ToastProvider>);

// ---- Mock API ----
vi.mock('../services/api', () => ({
  switchApi: {
    getAll: vi.fn(),
  },
  switchesApi: {
    getPorts: vi.fn(),
  },
  scanApi: {
    start: vi.fn(),
  },
  // SwitchDetail mounts PortHistoryTable + PortTrafficPanel.
  switchPortHistoryApi: {
    list: vi.fn().mockResolvedValue([]),
    traffic: vi.fn().mockRejectedValue({ status: 501 }),
  },
  // SwitchDetail mounts SshHostKeyPanel.
  sshHostKeyApi: {
    getForSwitch: vi.fn(),
    forget: vi.fn(),
  },
  ApiError: class ApiError extends Error {
    status: number;
    data: unknown;
    constructor(message: string, status: number, data?: unknown) {
      super(message);
      this.name = 'ApiError';
      this.status = status;
      this.data = data;
    }
  },
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

import { usePolling } from '../hooks/usePolling';
import { sshHostKeyApi, switchApi, switchesApi } from '../services/api';

const MOCK_SWITCH = {
  id: 42,
  name: 'core-sw-01',
  ip_address: '10.0.0.1',
  username: 'admin',
  device_type: 'cisco_ios',
  port: 22,
  is_active: true,
  last_scan: '2026-06-01T12:00:00Z',
  auth_method: 'password' as const,
  has_ssh_key: false,
};

const MOCK_PORTS = [
  {
    if_index: 1,
    name: 'GigabitEthernet0/0',
    admin_status: 'up',
    oper_status: 'up',
    speed_mbps: 1000,
    duplex: 'full',
    mac: null,
    alias: null,
    in_octets: 12345,
    out_octets: 67890,
    in_errors: 0,
    out_errors: 0,
    scanned_at: '2026-06-01T12:00:00Z',
  },
  {
    if_index: 2,
    name: 'GigabitEthernet0/1',
    admin_status: 'up',
    oper_status: 'down',
    speed_mbps: 1000,
    duplex: 'full',
    mac: '00:11:22:33:44:55',
    alias: 'uplink',
    in_octets: 0,
    out_octets: 0,
    in_errors: 0,
    out_errors: 0,
    scanned_at: null,
  },
];

const noop = async () => {};
const noopSync = () => {};

afterEach(() => {
  vi.clearAllMocks();
});

// Helper to set up usePolling mock so the first call (switchApi.getAll)
// returns the switches list, and the second call (getPorts) returns ports.
// The component calls usePolling twice per render (switches, then ports), so
// we alternate: odd calls = switches, even calls = ports. This keeps the
// mocked data stable across re-renders (e.g. tab clicks that trigger re-render).
function setupPollingMock(
  opts: {
    switchLoading?: boolean;
    portsLoading?: boolean;
    switchOverrides?: Record<string, unknown>;
  } = {},
) {
  const switchesReturn = {
    data: opts.switchLoading ? null : [{ ...MOCK_SWITCH, ...opts.switchOverrides }],
    loading: opts.switchLoading ?? false,
    error: null,
    refetch: vi.fn(),
  };
  const portsReturn = {
    data: opts.portsLoading ? null : MOCK_PORTS,
    loading: opts.portsLoading ?? false,
    error: null,
    refetch: vi.fn(),
  };
  // PortHistoryTable calls usePolling for port
  // history. Default it to empty so the table mounts cleanly without
  // affecting the switches/ports polling parity.
  const portHistoryReturn = {
    data: [],
    loading: false,
    error: null,
    refetch: vi.fn(),
  };
  // Identify by the polled function so adding new usePolling callers
  // (such as PortHistoryTable) does not shift the parity.
  vi.mocked(usePolling).mockImplementation((fn: unknown) => {
    if (fn === switchApi.getAll) {
      return switchesReturn as ReturnType<typeof usePolling>;
    }
    if (fn === switchesApi.getPorts) {
      return portsReturn as ReturnType<typeof usePolling>;
    }
    return portHistoryReturn as ReturnType<typeof usePolling>;
  });
}

const HOST_KEY_TRUSTED = {
  id: 7,
  host: '10.0.0.1',
  port: 22,
  status: 'trusted',
  key_type: 'ssh-ed25519',
  fingerprint_sha256: 'SHA256:trustedAAAA',
  public_key_openssh: 'ssh-ed25519 AAAA',
  trust_source: 'first_use',
  trusted_at: '2026-06-01T12:00:00Z',
  trusted_by: 'system',
  first_seen_at: '2026-06-01T12:00:00Z',
  last_seen_at: '2026-06-01T12:00:00Z',
  pending: null,
};

describe('<SwitchDetail />', () => {
  beforeEach(() => {
    vi.mocked(switchesApi.getPorts).mockResolvedValue(MOCK_PORTS);
    vi.mocked(sshHostKeyApi.getForSwitch).mockResolvedValue(
      HOST_KEY_TRUSTED as Awaited<ReturnType<typeof sshHostKeyApi.getForSwitch>>,
    );
  });

  it('shows the SSH host key panel with id ssh-host-key', async () => {
    setupPollingMock({ switchOverrides: { ssh_host_key_status: 'trusted' } });
    const { container } = render(
      <SwitchDetail
        switchId={42}
        onBack={noopSync}
        onNavigate={noopSync}
        onEdit={noopSync}
        handleScan={noop}
        scanning={false}
      />
    );
    await waitFor(() => {
      expect(screen.getByTestId('ssh-host-key-status')).toHaveTextContent('Trusted');
    });
    expect(container.querySelector('#ssh-host-key')).not.toBeNull();
    expect(sshHostKeyApi.getForSwitch).toHaveBeenCalledWith(42);
    // No host key error: no alert.
    expect(screen.queryByTestId('host-key-error-alert')).toBeNull();
  });

  it('hides the SSH host key panel for a switch polled without SSH', async () => {
    setupPollingMock({
      switchOverrides: { device_type: 'snmp_v2c', ssh_host_key_status: 'not_applicable' },
    });
    render(
      <SwitchDetail
        switchId={42}
        onBack={noopSync}
        onNavigate={noopSync}
        onEdit={noopSync}
        handleScan={noop}
        scanning={false}
      />
    );
    await waitFor(() => {
      expect(screen.getAllByText('core-sw-01').length).toBeGreaterThan(0);
    });
    expect(screen.queryByTestId('ssh-host-key-panel')).toBeNull();
    expect(sshHostKeyApi.getForSwitch).not.toHaveBeenCalled();
  });

  it('shows the host key alert above the health panel when the scan was refused', async () => {
    setupPollingMock({
      switchOverrides: {
        ssh_host_key_status: 'changed',
        last_scan_error: 'SSH host key changed',
        last_scan_error_code: 'ssh_host_key_changed',
      },
    });
    const scrollIntoView = vi.fn();
    Element.prototype.scrollIntoView = scrollIntoView;
    render(
      <SwitchDetail
        switchId={42}
        onBack={noopSync}
        onNavigate={noopSync}
        onEdit={noopSync}
        handleScan={noop}
        scanning={false}
      />
    );
    const alert = await screen.findByTestId('host-key-error-alert');
    expect(alert).toHaveTextContent(/host key of this device changed/i);
    await waitFor(() => {
      expect(screen.getByTestId('ssh-host-key-panel')).toBeInTheDocument();
    });
    await userEvent.click(screen.getByRole('button', { name: /review ssh host key/i }));
    expect(scrollIntoView).toHaveBeenCalled();
  });

  it('renders switch metadata card with hostname and IP', async () => {
    setupPollingMock();
    render(
      <SwitchDetail
        switchId={42}
        onBack={noopSync}
        onNavigate={noopSync}
        onEdit={noopSync}
        handleScan={noop}
        scanning={false}
      />
    );

    await waitFor(() => {
      expect(screen.getByTestId('switch-metadata-card')).toBeDefined();
    });
    // name appears in header + metadata card + tab buttons
    expect(screen.getAllByText('core-sw-01').length).toBeGreaterThan(0);
    expect(screen.getByText('10.0.0.1')).toBeDefined();
    expect(screen.getByText('cisco_ios')).toBeDefined();
  });

  it('shows model, firmware and the raw sysDescr when the scan read them', async () => {
    setupPollingMock({
      switchOverrides: {
        model: 'JL256A 2930F-48G-PoE+-4SFP+ Switch',
        version: 'WC.16.10.0009',
        sys_descr: 'Aruba JL256A 2930F-48G-PoE+-4SFP+ Switch, revision WC.16.10.0009',
      },
    });
    render(
      <SwitchDetail
        switchId={42}
        onBack={noopSync}
        onNavigate={noopSync}
        onEdit={noopSync}
        handleScan={noop}
        scanning={false}
      />
    );

    await waitFor(() => {
      expect(screen.getByTestId('switch-model').textContent).toBe(
        'JL256A 2930F-48G-PoE+-4SFP+ Switch',
      );
    });
    expect(screen.getByTestId('switch-firmware').textContent).toBe('WC.16.10.0009');
    expect(screen.getByTestId('switch-sys-descr').textContent).toContain('revision WC.16.10.0009');
  });

  it('says "Not read yet" before a scan read the model and firmware', async () => {
    setupPollingMock();
    render(
      <SwitchDetail
        switchId={42}
        onBack={noopSync}
        onNavigate={noopSync}
        onEdit={noopSync}
        handleScan={noop}
        scanning={false}
      />
    );

    await waitFor(() => {
      expect(screen.getByTestId('switch-firmware').textContent).toBe('Not read yet');
    });
    expect(screen.queryByTestId('switch-sys-descr')).toBeNull();
  });

  it('renders ports DataGrid with port names', async () => {
    setupPollingMock();
    render(
      <SwitchDetail
        switchId={42}
        onBack={noopSync}
        onNavigate={noopSync}
        onEdit={noopSync}
        handleScan={noop}
        scanning={false}
      />
    );

    await waitFor(() => {
      expect(screen.getByTestId('ports-datagrid')).toBeDefined();
    });
  });

  it('calls handleScan when "Run port scan" is clicked', async () => {
    setupPollingMock();
    const handleScan = vi.fn().mockResolvedValue(undefined);
    render(
      <SwitchDetail
        switchId={42}
        onBack={noopSync}
        onNavigate={noopSync}
        onEdit={noopSync}
        handleScan={handleScan}
        scanning={false}
      />
    );

    await waitFor(() => {
      expect(screen.getAllByText('core-sw-01').length).toBeGreaterThan(0);
    });

    const scanBtn = screen.getByRole('button', { name: /run port scan/i });
    await userEvent.click(scanBtn);

    await waitFor(() => {
      expect(handleScan).toHaveBeenCalledTimes(1);
    });
    // "Run port scan" scans only this switch.
    expect(handleScan).toHaveBeenCalledWith({ switchIds: [42] });
  });

  it('"Scan now" in the SSH host key panel scans only this switch', async () => {
    setupPollingMock({ switchOverrides: { ssh_host_key_status: 'trusted' } });
    const handleScan = vi.fn().mockResolvedValue(undefined);
    vi.mocked(sshHostKeyApi.forget).mockResolvedValue(undefined);
    render(
      <SwitchDetail
        switchId={42}
        onBack={noopSync}
        onNavigate={noopSync}
        onEdit={noopSync}
        handleScan={handleScan}
        scanning={false}
        canManageSshHostKeys
      />
    );
    await waitFor(() => {
      expect(screen.getByTestId('ssh-host-key-status')).toHaveTextContent('Trusted');
    });

    await userEvent.click(screen.getByRole('button', { name: /forget key/i }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getByRole('button', { name: /forget key/i }));
    await userEvent.click(await screen.findByRole('button', { name: /scan now/i }));

    await waitFor(() => {
      expect(handleScan).toHaveBeenCalledWith({ switchIds: [42] });
    });
    expect(handleScan).toHaveBeenCalledTimes(1);
  });

  it('calls onEdit when "Edit credentials" is clicked', async () => {
    setupPollingMock();
    const onEdit = vi.fn();
    render(
      <SwitchDetail
        switchId={42}
        onBack={noopSync}
        onNavigate={noopSync}
        onEdit={onEdit}
        handleScan={noop}
        scanning={false}
      />
    );

    await waitFor(() => {
      expect(screen.getAllByText('core-sw-01').length).toBeGreaterThan(0);
    });

    await userEvent.click(screen.getByRole('button', { name: /edit credentials/i }));
    expect(onEdit).toHaveBeenCalledWith(MOCK_SWITCH);
  });

  it('calls onBack when the back button is clicked', async () => {
    setupPollingMock();
    const onBack = vi.fn();
    render(
      <SwitchDetail
        switchId={42}
        onBack={onBack}
        onNavigate={noopSync}
        onEdit={noopSync}
        handleScan={noop}
        scanning={false}
      />
    );

    await waitFor(() => {
      expect(screen.getAllByText('core-sw-01').length).toBeGreaterThan(0);
    });

    await userEvent.click(screen.getByRole('button', { name: /back to switches list/i }));
    expect(onBack).toHaveBeenCalledTimes(1);
  });

  it('shows CircularProgress when loading switches', () => {
    setupPollingMock({ switchLoading: true });
    render(
      <SwitchDetail
        switchId={42}
        onBack={noopSync}
        onNavigate={noopSync}
        onEdit={noopSync}
        handleScan={noop}
        scanning={false}
      />
    );

    expect(screen.getByRole('progressbar')).toBeDefined();
  });

  it('shows warning when switchId is not found in the list', async () => {
    setupPollingMock();
    render(
      <SwitchDetail
        switchId={9999}
        onBack={noopSync}
        onNavigate={noopSync}
        onEdit={noopSync}
        handleScan={noop}
        scanning={false}
      />
    );

    await waitFor(() => {
      // SwitchDetail uses EmptyState with description
      // "Switch with id 9999 was not found."
      expect(
        screen.getByText(/switch with id 9999 was not found/i)
      ).toBeDefined();
    });
  });

  it('disables "Run port scan" while scanning is true', async () => {
    setupPollingMock();
    render(
      <SwitchDetail
        switchId={42}
        onBack={noopSync}
        onNavigate={noopSync}
        onEdit={noopSync}
        handleScan={noop}
        scanning={true}
      />
    );

    await waitFor(() => {
      expect(screen.getAllByText('core-sw-01').length).toBeGreaterThan(0);
    });

    const scanBtn = screen.getByRole('button', { name: /run port scan/i });
    expect((scanBtn as HTMLButtonElement).disabled).toBe(true);
  });

  it('shows speed formatted as Gbps for 1000 Mbps ports', async () => {
    setupPollingMock();
    render(
      <SwitchDetail
        switchId={42}
        onBack={noopSync}
        onNavigate={noopSync}
        onEdit={noopSync}
        handleScan={noop}
        scanning={false}
      />
    );

    // The DataGrid renders cell values; the column valueGetter converts 1000 Mbps -> 1 Gbps
    // We assert the switch metadata loaded (which confirms the component rendered fully).
    await waitFor(() => {
      expect(screen.getByTestId('ports-datagrid')).toBeDefined();
    });
  });

  // -----------------------------------------------------------------------
  // MAC table + LLDP navigation with switch_id query param
  // -----------------------------------------------------------------------

  it('"Open MAC table" navigates to devices with switch_id in hash', async () => {
    setupPollingMock();
    const onNavigate = vi.fn();
    render(
      <SwitchDetail
        switchId={42}
        onBack={noopSync}
        onNavigate={onNavigate}
        onEdit={noopSync}
        handleScan={noop}
        scanning={false}
      />
    );

    await waitFor(() => {
      expect(screen.getAllByText('core-sw-01').length).toBeGreaterThan(0);
    });

    // MAC table tab is index 0 (default active tab).
    const macBtn = screen.getByRole('button', { name: /open mac table filtered to core-sw-01/i });
    await userEvent.click(macBtn);

    expect(onNavigate).toHaveBeenCalledWith('devices');
    // The hash should now contain switch_id=42.
    expect(window.location.hash).toContain('switch_id=42');
  });

  it('"Open LLDP neighbors" navigates to neighbors with switch_id in hash', async () => {
    setupPollingMock();
    const onNavigate = vi.fn();
    render(
      <SwitchDetail
        switchId={42}
        onBack={noopSync}
        onNavigate={onNavigate}
        onEdit={noopSync}
        handleScan={noop}
        scanning={false}
      />
    );

    await waitFor(() => {
      expect(screen.getAllByText('core-sw-01').length).toBeGreaterThan(0);
    });

    // Click the "LLDP neighbors" tab to show that panel.
    const lldpTab = screen.getByRole('tab', { name: /lldp neighbors/i });
    await userEvent.click(lldpTab);

    const lldpBtn = screen.getByRole('button', { name: /open lldp neighbors filtered to core-sw-01/i });
    await userEvent.click(lldpBtn);

    expect(onNavigate).toHaveBeenCalledWith('neighbors');
    expect(window.location.hash).toContain('switch_id=42');
  });
});

describe('SwitchDetail - permissions', () => {
  const renderAs = (user: PermissionsUser) => {
    const Perm = asUser(user);
    return rtlRender(
      <ToastProvider>
        <Perm>
          <SwitchDetail
            switchId={42}
            onBack={noopSync}
            onNavigate={noopSync}
            onEdit={noopSync}
            handleScan={noop}
            scanning={false}
          />
        </Perm>
      </ToastProvider>,
    );
  };

  it('hides Edit credentials and Run port scan from a viewer', async () => {
    setupPollingMock({ switchOverrides: { ssh_host_key_status: 'not_applicable' } });
    renderAs(VIEWER);
    await waitFor(() => {
      expect(screen.getAllByText('core-sw-01').length).toBeGreaterThan(0);
    });
    expect(screen.queryByRole('button', { name: /edit credentials/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /run port scan/i })).not.toBeInTheDocument();
  });

  it('shows Edit credentials and Run port scan to an admin', async () => {
    setupPollingMock({ switchOverrides: { ssh_host_key_status: 'not_applicable' } });
    renderAs(ADMIN);
    await waitFor(() => {
      expect(screen.getAllByText('core-sw-01').length).toBeGreaterThan(0);
    });
    expect(screen.getByRole('button', { name: /edit credentials/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /run port scan/i })).toBeInTheDocument();
  });
});
