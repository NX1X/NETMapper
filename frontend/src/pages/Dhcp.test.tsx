// Tests for the Dhcp page.
//
// Coverage targets:
//   - DataGrid renders rows from GET /dhcp/leases
//   - Refresh button calls POST /dhcp/leases/refresh and shows snackbar
//   - 503 response renders the config-needed Alert (not a crash)
//   - Lease state chip color variants (active/expired/declined/reserved)
//   - Admin-only gate on Refresh button
//   - 403 on Refresh surfaces an error snackbar

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Dhcp } from './Dhcp';
import { ApiError } from '../services/api';

// Mock the dhcpApi so no real network calls are made.
vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../services/api')>();
  return {
    ...actual,
    dhcpApi: {
      getLeases: vi.fn(),
      refresh: vi.fn(),
    },
  };
});

import { dhcpApi } from '../services/api';
const mockGetLeases = dhcpApi.getLeases as ReturnType<typeof vi.fn>;
const mockRefresh = dhcpApi.refresh as ReturnType<typeof vi.fn>;

const SAMPLE_LEASES = [
  {
    id: 1,
    ip_address: '10.0.0.1',
    mac_address: 'aa:bb:cc:dd:ee:01',
    hostname: 'host-a',
    subnet_id: 1,
    client_id: null,
    valid_lifetime: 3600,
    expires_at: '2026-06-01T00:00:00Z',
    state: 'active',
    source: 'kea',
    fetched_at: '2026-05-27T00:00:00Z',
  },
  {
    id: 2,
    ip_address: '10.0.0.2',
    mac_address: 'aa:bb:cc:dd:ee:02',
    hostname: null,
    subnet_id: 1,
    client_id: null,
    valid_lifetime: 3600,
    expires_at: null,
    state: 'expired',
    source: 'kea',
    fetched_at: '2026-05-27T00:00:00Z',
  },
  {
    id: 3,
    ip_address: '10.0.0.3',
    mac_address: 'aa:bb:cc:dd:ee:03',
    hostname: null,
    subnet_id: null,
    client_id: null,
    valid_lifetime: null,
    expires_at: null,
    state: 'declined',
    source: 'kea',
    fetched_at: '2026-05-27T00:00:00Z',
  },
  {
    id: 4,
    ip_address: '10.0.0.4',
    mac_address: 'aa:bb:cc:dd:ee:04',
    hostname: 'reserved-host',
    subnet_id: 1,
    client_id: null,
    valid_lifetime: null,
    expires_at: null,
    state: 'reserved',
    source: 'kea',
    fetched_at: '2026-05-27T00:00:00Z',
  },
];

describe('<Dhcp />', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockGetLeases.mockResolvedValue(SAMPLE_LEASES);
    mockRefresh.mockResolvedValue({ leases_fetched: 42 });
  });

  afterEach(() => {
    vi.clearAllMocks();
  });

  it('renders the page heading', async () => {
    render(<Dhcp userRole="admin" />);
    expect(screen.getByRole('heading', { name: /dhcp leases/i })).toBeInTheDocument();
  });

  it('renders lease rows in the DataGrid after fetch', async () => {
    render(<Dhcp userRole="admin" />);

    await waitFor(() => {
      expect(screen.getByText('10.0.0.1')).toBeInTheDocument();
    });
    expect(screen.getByText('aa:bb:cc:dd:ee:01')).toBeInTheDocument();
    expect(screen.getByText('host-a')).toBeInTheDocument();
  });

  it('renders state chips for active, expired, declined, reserved', async () => {
    render(<Dhcp userRole="admin" />);

    await waitFor(() => {
      expect(screen.getByText('active')).toBeInTheDocument();
    });
    expect(screen.getByText('expired')).toBeInTheDocument();
    expect(screen.getByText('declined')).toBeInTheDocument();
    expect(screen.getByText('reserved')).toBeInTheDocument();
  });

  it('calls dhcpApi.refresh when admin clicks Refresh from Kea', async () => {
    const user = userEvent.setup();
    render(<Dhcp userRole="admin" />);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /refresh from kea/i })).toBeInTheDocument();
    });

    await user.click(screen.getByRole('button', { name: /refresh from kea/i }));

    await waitFor(() => {
      expect(mockRefresh).toHaveBeenCalledTimes(1);
    });

    // Success snackbar should appear with fetched count.
    await waitFor(() => {
      expect(screen.getByText(/42 leases fetched/i)).toBeInTheDocument();
    });
  });

  it('Refresh button is disabled for non-admin user', async () => {
    render(<Dhcp userRole="operator" />);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /refresh from kea/i })).toBeDisabled();
    });
  });

  it('403 on refresh surfaces an error snackbar (not a crash)', async () => {
    const user = userEvent.setup();
    mockRefresh.mockRejectedValueOnce(
      new ApiError('Forbidden', 403, { detail: 'Forbidden' })
    );

    render(<Dhcp userRole="admin" />);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /refresh from kea/i })).toBeInTheDocument();
    });

    await user.click(screen.getByRole('button', { name: /refresh from kea/i }));

    await waitFor(() => {
      expect(
        screen.getByText(/admin role required|do not have permission/i)
      ).toBeInTheDocument();
    });
  });

  it('renders config-needed Alert when GET /dhcp/leases returns 503', async () => {
    mockGetLeases.mockRejectedValueOnce(
      new ApiError('Service Unavailable', 503, {
        detail: 'DHCP_KEA_URL not configured',
      })
    );

    render(<Dhcp userRole="admin" />);

    await waitFor(() => {
      expect(
        screen.getByText(/DHCP integration not configured/i)
      ).toBeInTheDocument();
    });
  });
});
