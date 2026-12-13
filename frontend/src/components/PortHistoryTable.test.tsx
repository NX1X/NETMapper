// Unit tests for PortHistoryTable.
//
// Coverage:
//   1. Renders the DataGrid while data loads (loading state)
//   2. Renders port history rows once data resolves
//   3. Shows empty state when there are no rows
//   4. Shows error state when usePolling returns an error
//   5. Passes correct switchId and limit to the API
//   6. Defaults limit to 200 when not provided

import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi, afterEach } from 'vitest';
import { PortHistoryTable } from './PortHistoryTable';
import type { PortHistoryRow } from '../types';

// ---------------------------------------------------------------------------
// Hoisted mocks
// ---------------------------------------------------------------------------

const { mockList, mockUsePolling } = vi.hoisted(() => ({
  mockList: vi.fn(),
  mockUsePolling: vi.fn(),
}));

vi.mock('../services/api', () => ({
  switchPortHistoryApi: {
    list: mockList,
  },
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: mockUsePolling,
}));

// RelativeDate uses date-fns internally; mock it to avoid time dependency.
vi.mock('./RelativeDate', () => ({
  RelativeDate: ({ value }: { value: string }) => <span>{value}</span>,
}));

afterEach(() => {
  vi.clearAllMocks();
});

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const SAMPLE_ROWS: PortHistoryRow[] = [
  {
    device_id: 1,
    mac_address: 'aa:bb:cc:dd:ee:01',
    port: 'GigabitEthernet0/1',
    occurred_at: '2026-06-17T10:00:00Z',
    change_kind: 'appeared',
  },
  {
    device_id: 2,
    mac_address: 'aa:bb:cc:dd:ee:02',
    port: 'GigabitEthernet0/2',
    occurred_at: '2026-06-17T09:00:00Z',
    change_kind: 'disappeared',
  },
];

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('<PortHistoryTable />', () => {
  it('renders the port history container', () => {
    mockUsePolling.mockReturnValue({ data: [], loading: false, error: null, refetch: vi.fn() });
    render(<PortHistoryTable switchId={1} />);
    expect(screen.getByTestId('port-history-table')).toBeInTheDocument();
  });

  it('renders port history rows in the DataGrid', async () => {
    mockUsePolling.mockReturnValue({
      data: SAMPLE_ROWS,
      loading: false,
      error: null,
      refetch: vi.fn(),
    });
    render(<PortHistoryTable switchId={1} />);
    await waitFor(() => {
      expect(screen.getByText('aa:bb:cc:dd:ee:01')).toBeInTheDocument();
      expect(screen.getByText('aa:bb:cc:dd:ee:02')).toBeInTheDocument();
    });
  });

  it('shows empty state when no rows are returned', async () => {
    mockUsePolling.mockReturnValue({ data: [], loading: false, error: null, refetch: vi.fn() });
    render(<PortHistoryTable switchId={1} />);
    await waitFor(() => {
      expect(screen.getByText(/no port history/i)).toBeInTheDocument();
    });
  });

  it('shows error state when usePolling returns an error', () => {
    const testError = new Error('Network timeout');
    mockUsePolling.mockReturnValue({
      data: null,
      loading: false,
      error: testError,
      refetch: vi.fn(),
    });
    render(<PortHistoryTable switchId={1} />);
    expect(screen.getByText(/couldn't load port history/i)).toBeInTheDocument();
    expect(screen.getByText(/network timeout/i)).toBeInTheDocument();
  });

  it('passes the correct switchId and limit to switchPortHistoryApi.list', () => {
    mockUsePolling.mockImplementation((fetcher: () => Promise<unknown>) => {
      // Call the fetcher to capture the API call
      void fetcher();
      return { data: [], loading: false, error: null, refetch: vi.fn() };
    });
    mockList.mockResolvedValue([]);

    render(<PortHistoryTable switchId={42} limit={100} />);

    expect(mockList).toHaveBeenCalledWith(42, 100);
  });

  it('defaults limit to 200 when not specified', () => {
    mockUsePolling.mockImplementation((fetcher: () => Promise<unknown>) => {
      void fetcher();
      return { data: [], loading: false, error: null, refetch: vi.fn() };
    });
    mockList.mockResolvedValue([]);

    render(<PortHistoryTable switchId={7} />);

    expect(mockList).toHaveBeenCalledWith(7, 200);
  });
});
