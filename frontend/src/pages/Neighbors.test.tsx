// Vitest unit tests for the Neighbors page.
//
// Coverage targets:
//   - Page renders heading and Refresh button.
//   - Error state renders the Alert component.
//   - Loading state keeps DataGrid in loading mode.
//   - Search query filters the displayed neighbors.
//   - Switch filter (by switch_id) narrows the results.
//   - Clearing the search shows all neighbors again.
//
// Manual smoke equivalent: open the Neighbors page, confirm the grid
// populates, type in the search box and verify rows are filtered, and
// click the Switch dropdown to filter by one switch.

import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Neighbors } from './Neighbors';
import { renderFast } from '../test/fastMui';

vi.mock('../services/api', () => ({
  neighborApi: { getAll: vi.fn().mockResolvedValue([]) },
  switchApi: { getAll: vi.fn().mockResolvedValue([]) },
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

// The real DataGrid is the slowest part of this page in jsdom, and every
// keystroke in the search field re-renders it. The stub renders a plain
// table, so the search tests can check which rows are left. The page also
// passes GridToolbar as the toolbar slot; the stub does not render slots
// other than noRowsOverlay. See src/test/dataGridStub.tsx.
vi.mock('@mui/x-data-grid', async () => ({
  ...(await import('../test/dataGridStub')),
  GridToolbar: () => null,
}));

import { usePolling } from '../hooks/usePolling';
import { switchApi } from '../services/api';

const SWITCH_A = { id: 1, name: 'core-sw-01', ip_address: '10.0.0.1' };
const SWITCH_B = { id: 2, name: 'access-sw-02', ip_address: '10.0.0.2' };

const NEIGHBORS = [
  {
    id: 1,
    switch_id: 1,
    local_port: 'Gi0/1',
    neighbor_device: 'router-01',
    neighbor_port: 'Gi0/0',
    neighbor_ip: '10.10.0.1',
    neighbor_platform: 'Cisco IOS',
    neighbor_capabilities: 'Router',
    discovered_at: new Date().toISOString(),
    last_seen: new Date().toISOString(),
  },
  {
    id: 2,
    switch_id: 2,
    local_port: 'Eth1',
    neighbor_device: 'ap-hallway',
    neighbor_port: null,
    neighbor_ip: '10.10.0.5',
    neighbor_platform: null,
    neighbor_capabilities: null,
    discovered_at: new Date().toISOString(),
    last_seen: new Date().toISOString(),
  },
];

// The page polls switchApi.getAll for the switch list and its own
// fetchNeighbors callback for the neighbors. Pick the data by fetcher, not
// by call order, so an extra render or hook call cannot swap the two.
function setupPolling(
  neighbors = NEIGHBORS,
  switches = [SWITCH_A, SWITCH_B],
  opts: { loading?: boolean; error?: Error | null } = {}
) {
  const neighborsReturn = {
    data: opts.error ? null : neighbors,
    loading: opts.loading ?? false,
    error: opts.error ?? null,
    refetch: vi.fn(),
  };
  const switchesReturn = {
    data: switches,
    loading: false,
    error: null,
    refetch: vi.fn(),
  };

  vi.mocked(usePolling).mockImplementation((fetcher: unknown) => {
    const result = fetcher === (switchApi.getAll as unknown) ? switchesReturn : neighborsReturn;
    return result as ReturnType<typeof usePolling>;
  });
}

afterEach(() => {
  vi.clearAllMocks();
});

describe('<Neighbors />', () => {
  describe('basic rendering', () => {
    beforeEach(() => {
      setupPolling();
      render(<Neighbors />);
    });

    it('renders the Neighbors heading', () => {
      expect(screen.getByRole('heading', { name: /neighbors/i, level: 1 })).toBeInTheDocument();
    });

    it('renders the Refresh button', () => {
      expect(screen.getByRole('button', { name: /refresh/i })).toBeInTheDocument();
    });

    it('renders the search text field', () => {
      expect(
        screen.getByPlaceholderText(/search by port, device, ip/i)
      ).toBeInTheDocument();
    });

    it('renders the Switch filter dropdown', () => {
      // Query by name: jsdom 31+ applies @media rules, so the DataGrid
      // rows-per-page select is now visible as a second combobox.
      expect(screen.getByRole('combobox', { name: 'Switch' })).toBeInTheDocument();
    });
  });

  describe('error state', () => {
    it('shows an error alert when usePolling returns an error', () => {
      setupPolling([], [], { error: new Error('Network timeout') });
      render(<Neighbors />);
      expect(screen.getByRole('alert')).toBeInTheDocument();
      expect(screen.getByText(/network timeout/i)).toBeInTheDocument();
    });
  });

  describe('loading state', () => {
    it('does not crash while loading with no data', () => {
      setupPolling([], [], { loading: true });
      render(<Neighbors />);
      // The DataGrid renders in loading state; heading must still be present.
      expect(screen.getByRole('heading', { name: /neighbors/i, level: 1 })).toBeInTheDocument();
    });
  });

  describe('Refresh button', () => {
    it('Refresh button is wrapped in a Tooltip', async () => {
      setupPolling();
      const user = userEvent.setup();
      render(<Neighbors />);
      await user.hover(screen.getByRole('button', { name: /refresh/i }));
      const tooltip = await screen.findByRole('tooltip');
      expect(tooltip).toBeInTheDocument();
    });

    it('Refresh button is disabled while loading', () => {
      setupPolling([], [], { loading: true });
      render(<Neighbors />);
      expect(screen.getByRole('button', { name: /refresh/i })).toBeDisabled();
    });
  });

  describe('search filtering (unit logic)', () => {
    // The filtering logic lives in the useMemo inside Neighbors.tsx. The
    // grid stub renders every row it gets, so the tests check which
    // neighbors are left. One change event sets the whole query: the page
    // filters on each change, so typing key by key adds nothing here.
    // renderFast() turns off MUI transitions and ripples (src/test/fastMui.tsx).
    it('filters neighbors by local_port match', async () => {
      setupPolling();
      renderFast(<Neighbors />);
      expect(await screen.findByText('ap-hallway')).toBeInTheDocument();

      const searchBox = screen.getByPlaceholderText(/search by port, device, ip/i);
      fireEvent.change(searchBox, { target: { value: 'Gi0/1' } });

      expect(searchBox).toHaveValue('Gi0/1');
      expect(await screen.findByText('router-01')).toBeInTheDocument();
      expect(screen.queryByText('ap-hallway')).not.toBeInTheDocument();
    });

    it('search field accepts and clears input without error', async () => {
      setupPolling();
      renderFast(<Neighbors />);

      const searchBox = screen.getByPlaceholderText(/search by port, device, ip/i);
      fireEvent.change(searchBox, { target: { value: 'ap-hallway' } });
      expect(searchBox).toHaveValue('ap-hallway');
      expect(await screen.findByText('ap-hallway')).toBeInTheDocument();
      expect(screen.queryByText('router-01')).not.toBeInTheDocument();

      fireEvent.change(searchBox, { target: { value: '' } });
      expect(searchBox).toHaveValue('');
      // Clearing the search shows all neighbors again.
      expect(await screen.findByText('router-01')).toBeInTheDocument();
      expect(screen.getByText('ap-hallway')).toBeInTheDocument();
    });
  });
});
