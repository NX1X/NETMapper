// Switches page: "Add switch" from the command palette opens the dialog,
// on load and while the page is open, but never for a user who cannot add.

import { act, render as rtlRender, screen } from '@testing-library/react';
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
import { requestAddSwitch, takeAddSwitchRequest } from '../services/paletteHandoff';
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

beforeEach(() => {
  localStorage.setItem('netmapper.tour_seen.switches', '1');
  vi.mocked(usePolling).mockReturnValue({
    data: [],
    loading: false,
    error: null,
    refetch: vi.fn(),
  } as ReturnType<typeof usePolling>);
});

afterEach(() => {
  takeAddSwitchRequest();
  vi.clearAllMocks();
});

describe('Switches: Add switch from the command palette', () => {
  it('opens the Add Switch dialog when the page loads with a request', async () => {
    requestAddSwitch();
    renderAs(ADMIN, <Switches scanning={false} handleScan={noop} />);
    expect(await screen.findByRole('dialog', { name: 'Add Switch' })).toBeInTheDocument();
  });

  it('opens the dialog when a request arrives while the page is open', async () => {
    renderAs(ADMIN, <Switches scanning={false} handleScan={noop} />);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    act(() => requestAddSwitch());
    expect(await screen.findByRole('dialog', { name: 'Add Switch' })).toBeInTheDocument();
  });

  it('does not open it for a viewer', async () => {
    requestAddSwitch();
    renderAs(VIEWER, <Switches scanning={false} handleScan={noop} />);
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20));
    });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });
});
