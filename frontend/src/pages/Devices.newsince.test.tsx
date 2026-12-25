// Devices page: "New" marks and the ?new=1 filter ("New since your last visit").

import { act, render as rtlRender, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ReactElement } from 'react';
import { Devices } from './Devices';
import { ToastProvider } from '../components/ToastProvider';
import { setVisitState } from '../hooks/useLastVisit';

const render = (ui: ReactElement) => rtlRender(<ToastProvider>{ui}</ToastProvider>);

vi.mock('../services/api', () => ({
  deviceApi: {
    getAll: vi.fn().mockResolvedValue([]),
    delete: vi.fn(),
    bulkAction: vi.fn(),
    downloadCsv: vi.fn(),
    getHistory: vi.fn().mockResolvedValue([]),
    classify: vi.fn(),
  },
  switchApi: { getAll: vi.fn().mockResolvedValue([]) },
  deviceBulkTagApi: { bulkTag: vi.fn() },
  deviceKindApi: { classifyOne: vi.fn(), classifyAll: vi.fn(), override: vi.fn() },
  visitApi: { record: vi.fn(), markSeen: vi.fn() },
  ApiError: class ApiError extends Error {},
}));

vi.mock('../hooks/usePolling', () => ({ usePolling: vi.fn() }));
vi.mock('../components/DeviceTimelineDrawer', () => ({ DeviceTimelineDrawer: () => null }));
vi.mock('../components/BulkActionBar', () => ({ BulkActionBar: () => null }));
vi.mock('../components/DeviceTagsChip', () => ({ DeviceTagsChip: () => null }));
vi.mock('../services/preferencesApi', () => ({
  preferencesApi: {
    get: vi.fn().mockResolvedValue({ kind: 'device_tags', value: {}, updated_at: '' }),
    put: vi.fn(),
    delete: vi.fn(),
    listAll: vi.fn().mockResolvedValue([]),
  },
  PREFERENCE_KINDS: {
    topology_bookmarks: 'netmapper.topology.bookmarks',
    device_tags: 'netmapper.device_tags',
    dashboard_layout: 'netmapper.dashboard_order',
  },
}));

let mockIsMobile = false;
vi.mock('@mui/material/useMediaQuery', () => ({ default: () => mockIsMobile }));

import { usePolling } from '../hooks/usePolling';

const device = (id: number, mac: string, firstSeen: string) => ({
  id,
  mac_address: mac,
  ip_address: `10.0.0.${id}`,
  vlan: null,
  port: null,
  vendor: null,
  hostname: null,
  device_type: null,
  os_type: null,
  os_version: null,
  model: null,
  first_seen: firstSeen,
  last_seen: firstSeen,
  is_active: true,
  os_family: null,
  os_label: null,
  vendor_label: null,
  classified_at: null,
});

const NEW_DEVICE = device(1, 'AA:AA:AA:AA:AA:01', '2026-12-21T07:00:00Z');
const OLD_DEVICE = device(2, 'BB:BB:BB:BB:BB:02', '2026-11-01T07:00:00Z');

beforeEach(() => {
  const devices = { data: [NEW_DEVICE, OLD_DEVICE], loading: false, error: null, refetch: vi.fn() };
  const switches = { data: [], loading: false, error: null, refetch: vi.fn() };
  let n = 0;
  vi.mocked(usePolling).mockImplementation(() => {
    const out = n % 2 === 0 ? switches : devices;
    n++;
    return out as ReturnType<typeof usePolling>;
  });
  act(() =>
    setVisitState({
      previous_visit_at: '2026-12-20T08:00:00Z',
      last_seen_at: '2026-12-21T08:00:00Z',
      new_visit: true,
      summary: {
        since: '2026-12-20T08:00:00Z',
        devices_new: 1,
        alerts_new: 0,
        alerts_resolved: 0,
        switches_changed: 0,
        switch_ids_changed: [],
        scans_finished: 0,
      },
    })
  );
});

afterEach(() => {
  act(() => setVisitState(null));
  window.location.hash = '';
  mockIsMobile = false;
  vi.clearAllMocks();
});

describe('<Devices /> new since last visit', () => {
  it('marks only devices first seen after the previous visit (grid)', () => {
    render(<Devices />);
    const marks = screen.getAllByTestId('new-mark');
    expect(marks).toHaveLength(1);
    const row = marks[0].closest('[role="row"]') as HTMLElement;
    expect(row).toHaveTextContent('AA:AA:AA:AA:AA:01');
  });

  it('marks new devices in the mobile cards', () => {
    mockIsMobile = true;
    render(<Devices />);
    const list = screen.getByTestId('device-card-list');
    expect(list.querySelectorAll('[data-testid="new-mark"]')).toHaveLength(1);
  });

  it('?new=1 shows only the new devices', () => {
    window.location.hash = '#/devices?new=1';
    mockIsMobile = true;
    render(<Devices />);
    expect(screen.getByTestId('new-filter-banner')).toBeInTheDocument();
    expect(screen.getByText('AA:AA:AA:AA:AA:01')).toBeInTheDocument();
    expect(screen.queryByText('BB:BB:BB:BB:BB:02')).not.toBeInTheDocument();
  });

  it('?search= fills the search box', () => {
    window.location.hash = '#/devices?search=BB:BB';
    mockIsMobile = true;
    render(<Devices />);
    expect(screen.queryByText('AA:AA:AA:AA:AA:01')).not.toBeInTheDocument();
    expect(screen.getByText('BB:BB:BB:BB:BB:02')).toBeInTheDocument();
  });
});
