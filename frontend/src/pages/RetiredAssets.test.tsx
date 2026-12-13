// RetiredAssets.test.tsx - unit tests
//
// Tests cover:
//   1. Renders empty-state when backend returns []
//   2. Renders switch rows when data contains switches
//   3. Renders device rows when data contains devices
//   4. Unretire switch button fires POST /switches/{id}/unretire and removes row
//   5. Unretire device button fires POST /devices/{id}/unretire and removes row
//   6. Error toast appears when unretire call fails

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import type { RetiredAsset } from '../types';

// ---- Mock the API module before importing the page ----
vi.mock('../services/api', () => ({
  retiredAssetsApi: {
    list: vi.fn(),
    unretireSwitch: vi.fn(),
    unretireDevice: vi.fn(),
  },
}));

// ---- Mock usePolling so we control what data the page sees ----
vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

import RetiredAssetsPage from './RetiredAssets';
import { retiredAssetsApi } from '../services/api';
import { usePolling } from '../hooks/usePolling';

const mockUsePolling = usePolling as ReturnType<typeof vi.fn>;
const mockApi = retiredAssetsApi as {
  list: ReturnType<typeof vi.fn>;
  unretireSwitch: ReturnType<typeof vi.fn>;
  unretireDevice: ReturnType<typeof vi.fn>;
};

const SAMPLE_SWITCH: RetiredAsset = {
  kind: 'switch',
  id: 1,
  name: 'core-sw-01',
  ip_address: '10.0.0.1',
  mac_address: null,
  retired_at: '2026-01-15T10:00:00Z',
  last_seen: '2026-01-14T09:00:00Z',
};

const SAMPLE_DEVICE: RetiredAsset = {
  kind: 'device',
  id: 42,
  name: 'workstation-A',
  ip_address: '192.168.1.100',
  mac_address: 'AA:BB:CC:DD:EE:FF',
  retired_at: '2026-02-01T08:30:00Z',
  last_seen: '2026-01-31T07:00:00Z',
};

function setupPolling(
  data: RetiredAsset[] | null,
  options: { loading?: boolean; error?: Error | null } = {}
) {
  mockUsePolling.mockReturnValue({
    data,
    loading: options.loading ?? false,
    error: options.error ?? null,
    refetch: vi.fn(),
  });
}

beforeEach(() => {
  vi.clearAllMocks();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('RetiredAssets page', () => {
  it('renders empty state when backend returns an empty list', () => {
    setupPolling([]);
    render(<RetiredAssetsPage />);
    expect(screen.getByTestId('empty-state')).toBeInTheDocument();
    expect(screen.getByText(/No retired assets/i)).toBeInTheDocument();
  });

  it('renders switch rows when data contains retired switches', () => {
    setupPolling([SAMPLE_SWITCH]);
    render(<RetiredAssetsPage />);
    expect(screen.getByText('core-sw-01')).toBeInTheDocument();
    expect(screen.getByText('10.0.0.1')).toBeInTheDocument();
  });

  it('renders device rows when data contains retired devices', () => {
    setupPolling([SAMPLE_DEVICE]);
    render(<RetiredAssetsPage />);
    expect(screen.getByText('AA:BB:CC:DD:EE:FF')).toBeInTheDocument();
  });

  it('calls unretireSwitch and removes row from local state on success', async () => {
    mockApi.unretireSwitch.mockResolvedValue(undefined);
    setupPolling([SAMPLE_SWITCH]);
    render(<RetiredAssetsPage />);

    const btn = screen.getByRole('button', { name: /unretire core-sw-01/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(mockApi.unretireSwitch).toHaveBeenCalledWith(1);
    });
    // Row should disappear from the DOM after success.
    await waitFor(() => {
      expect(screen.queryByText('core-sw-01')).not.toBeInTheDocument();
    });
  });

  it('calls unretireDevice and removes row from local state on success', async () => {
    mockApi.unretireDevice.mockResolvedValue(undefined);
    setupPolling([SAMPLE_DEVICE]);
    render(<RetiredAssetsPage />);

    const btn = screen.getByRole('button', { name: /unretire aa:bb:cc:dd:ee:ff/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(mockApi.unretireDevice).toHaveBeenCalledWith(42);
    });
    await waitFor(() => {
      expect(screen.queryByText('AA:BB:CC:DD:EE:FF')).not.toBeInTheDocument();
    });
  });

  it('shows an error snackbar when the unretire call fails', async () => {
    mockApi.unretireSwitch.mockRejectedValue(new Error('Server error'));
    setupPolling([SAMPLE_SWITCH]);
    render(<RetiredAssetsPage />);

    const btn = screen.getByRole('button', { name: /unretire core-sw-01/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(screen.getByText('Server error')).toBeInTheDocument();
    });
    // Row must still be in the table (not removed on failure).
    expect(screen.getByText('core-sw-01')).toBeInTheDocument();
  });

  it('shows loading spinner while data is being fetched', () => {
    setupPolling(null, { loading: true });
    render(<RetiredAssetsPage />);
    expect(screen.getByRole('progressbar')).toBeInTheDocument();
  });

  it('shows error alert when polling fails', () => {
    setupPolling(null, { loading: false, error: new Error('Network failure') });
    render(<RetiredAssetsPage />);
    expect(screen.getByText('Network failure')).toBeInTheDocument();
  });
});
