// Firmware and OS version columns.
//
// Covers:
//   - Switches grid: "Model / Firmware" column, its sort/filter value and cell.
//   - Devices grid: "OS Version" column, hidden by default.
//   - Neighbors page: "Software" column and search on it.
//   - Topology: firmware text on switch and external nodes.

import { render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { GridColDef } from '@mui/x-data-grid';
import type { Device, Switch } from '../types';
import { makeSwitchColumns } from './Switches.columns';
import { DEVICE_HIDDEN_COLUMNS, makeDeviceColumns } from './Devices.columns';
import { buildGraph, firmwareLabel } from '../components/topology/graph';
import { Neighbors } from './Neighbors';

vi.mock('../services/api', () => ({
  neighborApi: { getAll: vi.fn().mockResolvedValue([]) },
  switchApi: { getAll: vi.fn().mockResolvedValue([]) },
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

vi.mock('@mui/x-data-grid', async () => ({
  ...(await import('../test/dataGridStub')),
  GridToolbar: () => null,
}));

import { usePolling } from '../hooks/usePolling';
import { switchApi } from '../services/api';

afterEach(() => {
  vi.clearAllMocks();
});

const SWITCH: Switch = {
  id: 7,
  name: 'core-sw-01',
  ip_address: '10.0.0.1',
  username: 'admin',
  device_type: 'cisco_ios',
  port: 22,
  is_active: true,
  last_scan: null,
  auth_method: 'password',
  has_ssh_key: false,
  model: 'WS-C2960X-48FPD-L',
  version: '15.2(7)E2',
};

function column<T extends object>(cols: GridColDef<T>[], field: string): GridColDef<T> {
  const col = cols.find((c) => c.field === field);
  if (!col) throw new Error(`no column ${field}`);
  return col;
}

describe('Switches grid firmware column', () => {
  const cols = makeSwitchColumns({ onEdit: vi.fn(), onDelete: vi.fn() });

  it('has a Model / Firmware column that sorts on model and firmware', () => {
    const col = column(cols, 'version');
    expect(col.headerName).toBe('Model / Firmware');
    const getter = col.valueGetter as unknown as (v: unknown, row: Switch) => string;
    expect(getter(undefined, SWITCH)).toBe('WS-C2960X-48FPD-L 15.2(7)E2');
  });

  it('renders model and firmware, or "Not read yet"', () => {
    const col = column(cols, 'version');
    const renderCell = col.renderCell as unknown as (p: { row: Switch }) => React.ReactNode;
    const { unmount } = render(<>{renderCell({ row: SWITCH })}</>);
    expect(screen.getByTestId('switch-firmware-7').textContent).toContain('15.2(7)E2');
    expect(screen.getByTestId('switch-firmware-7').textContent).toContain('WS-C2960X-48FPD-L');
    unmount();
    render(<>{renderCell({ row: { ...SWITCH, model: null, version: null } })}</>);
    expect(screen.getByText('Not read yet')).toBeDefined();
  });
});

describe('Devices grid OS version column', () => {
  it('exists and starts hidden', () => {
    const cols = makeDeviceColumns({
      onDelete: vi.fn(),
      onViewHistory: vi.fn(),
      onKindMenuOpen: vi.fn(),
      tagMap: {},
    });
    expect(column<Device>(cols, 'os_version').headerName).toBe('OS Version');
    expect(DEVICE_HIDDEN_COLUMNS.os_version).toBe(false);
  });
});

describe('Topology firmware tooltip data', () => {
  it('joins model and firmware, empty when neither is known', () => {
    expect(firmwareLabel('M', 'V')).toBe('M, V');
    expect(firmwareLabel(null, 'V')).toBe('V');
    expect(firmwareLabel(undefined, null)).toBe('');
  });

  it('puts firmware on switch and external nodes', () => {
    const graph = buildGraph(
      [SWITCH],
      [
        {
          switch_id: 7,
          local_port: 'Gi1/0/1',
          neighbor_device: 'phone-101',
          neighbor_port: 'eth0',
          neighbor_ip: null,
          neighbor_platform: 'Desk phone',
          neighbor_software_version: 'sip-12.4.2',
        },
      ],
    );
    const sw = graph.nodes.find((n) => n.id === 'sw-7');
    const ext = graph.nodes.find((n) => n.type === 'externalNode');
    expect(sw?.data.firmware).toBe('WS-C2960X-48FPD-L, 15.2(7)E2');
    expect(ext?.data.firmware).toBe('Desk phone, sip-12.4.2');
  });
});

describe('Neighbors software column', () => {
  const NEIGHBORS = [
    {
      id: 1,
      switch_id: 7,
      local_port: 'Gi0/1',
      neighbor_device: 'phone-101',
      neighbor_port: 'eth0',
      neighbor_ip: null,
      neighbor_platform: 'Desk phone',
      neighbor_software_version: 'sip-12.4.2',
      neighbor_capabilities: null,
      discovered_at: new Date().toISOString(),
      last_seen: new Date().toISOString(),
    },
  ];

  it('shows the software version the neighbor advertises', () => {
    vi.mocked(usePolling).mockImplementation((fetcher: unknown) => {
      const data = fetcher === (switchApi.getAll as unknown) ? [SWITCH] : NEIGHBORS;
      return { data, loading: false, error: null, refetch: vi.fn() } as ReturnType<
        typeof usePolling
      >;
    });
    render(<Neighbors />);
    expect(screen.getByText('Software')).toBeDefined();
    expect(screen.getByText('sip-12.4.2')).toBeDefined();
  });
});
