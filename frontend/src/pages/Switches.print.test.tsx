// Switches page print view: `beforeprint` mounts a plain table of all
// switches of the status filter, sorted by name, and the grid is marked
// no-print.

import { act, render as rtlRender, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ReactElement } from 'react';

vi.mock('@mui/x-data-grid', () => import('../test/dataGridStub'));

vi.mock('../services/api', () => ({
  switchApi: { getAll: vi.fn().mockResolvedValue([]), create: vi.fn(), update: vi.fn(), delete: vi.fn() },
  switchRotationApi: { bulkMarkRotated: vi.fn() },
  switchImportApi: { dryRun: vi.fn(), commit: vi.fn() },
  sshHostKeyApi: { list: vi.fn(), trust: vi.fn() },
}));

vi.mock('../hooks/usePolling', () => ({ usePolling: vi.fn() }));

import { Switches } from './Switches';
import { ToastProvider } from '../components/ToastProvider';
import { usePolling } from '../hooks/usePolling';
import type { Switch } from '../types';
import { VIEWER, asUser } from '../test/permissions';

const noop = async () => {};

const render = (ui: ReactElement) => {
  const Perm = asUser(VIEWER);
  return rtlRender(
    <ToastProvider>
      <Perm>{ui}</Perm>
    </ToastProvider>,
  );
};

const sw = (id: number): Switch => ({
  id,
  // Names in reverse order, so the sort is visible.
  name: `sw-${String(100 - id).padStart(3, '0')}`,
  ip_address: `10.0.0.${id}`,
  username: 'admin',
  device_type: 'cisco_ios',
  port: 22,
  is_active: true,
  last_scan: null,
  auth_method: 'password',
  has_ssh_key: false,
  status: id % 2 === 0 ? 'online' : 'offline',
});

beforeEach(() => {
  localStorage.setItem('netmapper.tour_seen.switches', '1');
  vi.mocked(usePolling).mockReturnValue({
    data: Array.from({ length: 40 }, (_, i) => sw(i + 1)),
    loading: false,
    error: null,
    refetch: vi.fn(),
  } as ReturnType<typeof usePolling>);
});

afterEach(() => vi.clearAllMocks());

describe('Switches: print view', () => {
  it('prints all switches by name and hides the grid on paper', () => {
    render(<Switches scanning={false} handleScan={noop} />);
    expect(screen.getByRole('grid').closest('[data-no-print="true"]')).not.toBeNull();
    expect(screen.queryByTestId('switches-print-table')).toBeNull();

    act(() => void window.dispatchEvent(new Event('beforeprint')));
    const table = within(screen.getByTestId('switches-print-table')).getByRole('table', {
      name: 'Switches (all)',
    });
    const rows = within(table).getAllByRole('row');
    expect(rows).toHaveLength(41);
    expect(rows[1]).toHaveTextContent('sw-060');
    expect(rows[1]).toHaveTextContent('Online');
    act(() => void window.dispatchEvent(new Event('afterprint')));
  });
});
