// Switches page: viewers see only what they can run.
//   - A viewer (no switches:write, no scan:trigger) sees no Start Scan,
//     Add Switch, Import or Edit / Delete, and the empty state does not
//     tell them to add a switch.
//   - An admin sees every action.

import { render as rtlRender, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ReactElement } from 'react';

vi.mock('@mui/x-data-grid', () => import('../test/dataGridStub'));

vi.mock('../services/api', () => ({
  switchApi: {
    getAll: vi.fn().mockResolvedValue([]),
    create: vi.fn(),
    update: vi.fn(),
    delete: vi.fn(),
  },
  switchRotationApi: { bulkMarkRotated: vi.fn() },
  switchImportApi: { dryRun: vi.fn(), commit: vi.fn() },
  sshHostKeyApi: { list: vi.fn(), trust: vi.fn() },
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

import { Switches } from './Switches';
import { ToastProvider } from '../components/ToastProvider';
import { usePolling } from '../hooks/usePolling';
import type { Switch } from '../types';
import type { PermissionsUser } from '../contexts/permissionsContextValue';
import { ADMIN, VIEWER, asUser } from '../test/permissions';

const noop = async () => {};

const renderAs = (user: PermissionsUser, ui: ReactElement) => {
  const Perm = asUser(user);
  return rtlRender(
    <ToastProvider>
      <Perm>{ui}</Perm>
    </ToastProvider>,
  );
};

const SWITCH: Switch = {
  id: 1,
  name: 'sw-1',
  ip_address: '10.0.0.1',
  username: 'admin',
  device_type: 'cisco_ios',
  port: 22,
  is_active: true,
  last_scan: null,
  auth_method: 'password',
  has_ssh_key: false,
  ssh_host_key_status: 'trusted',
};

function setRows(rows: Switch[]) {
  vi.mocked(usePolling).mockReturnValue({
    data: rows,
    loading: false,
    error: null,
    refetch: vi.fn(),
  } as ReturnType<typeof usePolling>);
}

beforeEach(() => {
  localStorage.setItem('netmapper.tour_seen.switches', '1');
});

afterEach(() => {
  vi.clearAllMocks();
});

describe('Switches: permissions', () => {
  it('hides every write and scan action from a viewer', () => {
    setRows([SWITCH]);
    renderAs(VIEWER, <Switches scanning={false} handleScan={noop} />);

    expect(screen.getByText('sw-1')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /start scan/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^add switch$/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /import switches/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /edit switch sw-1/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /delete switch sw-1/i })).not.toBeInTheDocument();
    // Read-only controls stay.
    expect(screen.getByRole('button', { name: /refresh/i })).toBeInTheDocument();
  });

  it('tells a viewer to ask an administrator when there are no switches', () => {
    setRows([]);
    renderAs(VIEWER, <Switches scanning={false} handleScan={noop} />);
    expect(screen.getByText(/ask an administrator to add a switch/i)).toBeInTheDocument();
    expect(screen.queryByText(/add a switch to start scanning/i)).not.toBeInTheDocument();
    expect(screen.getByTestId('empty-drawing-switch')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /add your first switch/i })).not.toBeInTheDocument();
  });

  it('offers an admin "Add your first switch" in the empty state, which opens the dialog', async () => {
    setRows([]);
    renderAs(ADMIN, <Switches scanning={false} handleScan={noop} />);
    expect(screen.getByText(/add a switch to start scanning/i)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Add your first switch' }));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
  });

  it('shows every action to an admin', () => {
    setRows([SWITCH]);
    renderAs(ADMIN, <Switches scanning={false} handleScan={noop} />);

    expect(screen.getByRole('button', { name: /start scan/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^add switch$/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /import switches/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /edit switch sw-1/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /delete switch sw-1/i })).toBeInTheDocument();
  });
});
