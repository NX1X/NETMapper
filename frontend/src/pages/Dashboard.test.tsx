// Dashboard page tests.
// What this covers:
//   - The Dashboard page renders the Start Scan button wrapped in a MUI Tooltip.
//   - Hovering the Start Scan button surfaces a tooltip with descriptive text.
// Manual smoke equivalent: open the Dashboard page, hover the Start Scan button,
// and confirm a tooltip appears describing what the button does.

import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Dashboard } from './Dashboard';
import { ADMIN, VIEWER, asUser } from '../test/permissions';

// Mock preferencesApi so usePreference (dashboard_layout) does not make real
// fetch calls. Returns null (no server row) so the hook falls back to the
// DEFAULT_ORDER and the Dashboard renders normally.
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

// Mock the API modules
vi.mock('../services/api', () => ({
  deviceApi: {
    getStats: vi.fn().mockResolvedValue({
      totalDevices: 0,
      activeDevices: 0,
      inactiveDevices: 0,
      totalSwitches: 0,
      activeSwitches: 0,
      lastScanTime: null,
      topVendors: [],
      devicesPerVlan: [],
      osFamilies: [],
    }),
  },
  // SetupStatusWidget (the first-run guide card) is mounted by Dashboard. It
  // hides itself without a FirstRunGuideProvider, so it does not affect the
  // test. The all-complete status is a fallback.
  bootstrapApi: {
    getStatus: vi.fn().mockResolvedValue({
      has_switch: true,
      has_scan: true,
      has_notification_channel: true,
      has_scan_schedule: true,
    }),
  },
  // Activity feed uses auditLogApi.recent (admin-only).
  auditLogApi: {
    recent: vi.fn().mockResolvedValue([]),
  },
}));

// Mock usePolling to return stats immediately
vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn().mockReturnValue({
    data: {
      totalDevices: 0,
      activeDevices: 0,
      inactiveDevices: 0,
      totalSwitches: 0,
      activeSwitches: 0,
      lastScanTime: null,
      topVendors: [],
      devicesPerVlan: [],
      osFamilies: [],
    },
    loading: false,
    error: null,
    refetch: vi.fn(),
  }),
}));

const noop = async () => {};

afterEach(() => {
  vi.clearAllMocks();
});

describe('<Dashboard /> - tour order', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it('does not start the tour while a blocking dialog is open, then starts after', () => {
    const { rerender } = render(<Dashboard scanning={false} handleScan={noop} tourBlocked />);
    expect(screen.queryByRole('dialog', { name: /tour step/i })).not.toBeInTheDocument();
    rerender(<Dashboard scanning={false} handleScan={noop} tourBlocked={false} />);
    expect(screen.getByRole('dialog', { name: /tour step 1/i })).toBeInTheDocument();
  });

  it('starts the tour immediately when nothing blocks it', () => {
    render(<Dashboard scanning={false} handleScan={noop} />);
    expect(screen.getByRole('dialog', { name: /tour step 1/i })).toBeInTheDocument();
  });

  it('closing the tour with X marks it seen so it does not return', () => {
    const { unmount } = render(<Dashboard scanning={false} handleScan={noop} />);
    fireEvent.click(screen.getByRole('button', { name: /skip tour/i }));
    expect(screen.queryByRole('dialog', { name: /tour step/i })).not.toBeInTheDocument();
    unmount();
    render(<Dashboard scanning={false} handleScan={noop} />);
    expect(screen.queryByRole('dialog', { name: /tour step/i })).not.toBeInTheDocument();
  });
});

describe('<Dashboard />', () => {
  it('renders the Start Scan button', () => {
    render(<Dashboard scanning={false} handleScan={noop} />);
    expect(screen.getByRole('button', { name: /start scan/i })).toBeInTheDocument();
  });

  it('Start Scan button is wrapped in a Tooltip with descriptive text', async () => {
    const user = userEvent.setup();
    render(<Dashboard scanning={false} handleScan={noop} />);

    const scanButton = screen.getByRole('button', { name: /start scan/i });
    await user.hover(scanButton);

    // MUI Tooltip renders into a portal as role="tooltip". The
    // PageTour overlay registers its own tooltip on mount, so we
    // poll until a tooltip with text matching "scan" shows up.
    await waitFor(() => {
      const tooltips = screen.queryAllByRole('tooltip');
      const scanTooltip = tooltips.find((t) =>
        t.textContent?.toLowerCase().includes('scan')
      );
      expect(scanTooltip).toBeDefined();
    });
  });

  it('Start Scan button is disabled while scanning is true', () => {
    render(<Dashboard scanning={true} handleScan={noop} />);
    const scanButton = screen.getByRole('button', { name: /scanning/i });
    expect(scanButton).toBeDisabled();
  });
});

describe('<Dashboard /> - permissions', () => {
  beforeEach(() => {
    // Mark the tour seen so its overlay does not get in the way.
    localStorage.setItem('netmapper.tour_seen.dashboard', '1');
  });

  it('hides Start Scan from a viewer (no scan:trigger)', () => {
    render(<Dashboard scanning={false} handleScan={noop} />, { wrapper: asUser(VIEWER) });
    expect(screen.queryByRole('button', { name: /start scan/i })).not.toBeInTheDocument();
    // Read-only controls stay.
    expect(screen.getByRole('button', { name: /customize/i })).toBeInTheDocument();
  });

  it('shows Start Scan to an admin', () => {
    render(<Dashboard scanning={false} handleScan={noop} />, { wrapper: asUser(ADMIN) });
    expect(screen.getByRole('button', { name: /start scan/i })).toBeInTheDocument();
  });

  it('leaves the Start a scan step out of the viewer tour', () => {
    localStorage.clear();
    render(<Dashboard scanning={false} handleScan={noop} />, { wrapper: asUser(VIEWER) });
    expect(screen.getByRole('dialog', { name: /tour step 1 of 4/i })).toBeInTheDocument();
  });
});
