// Switches page: "Scan selected" in the selection bar.
//   - It scans only the selected switches, through the App-level handleScan
//     (the same flow as Start Scan, so the AppBar progress chip shows it).
//   - Disabled switches are left out of the scope; with only disabled
//     switches selected the button is disabled.
//   - It is disabled while a scan runs.
//   - A user without scan:trigger does not see it.
//
// The real DataGrid checkbox selection is hard to drive in jsdom, so this
// file mocks the grid with one "Select <name>" button per row that reports
// the selection through onRowSelectionModelChange.

import { render as rtlRender, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ReactElement } from 'react';

const { selected } = vi.hoisted(() => ({ selected: new Set<number>() }));

vi.mock('@mui/x-data-grid', () => ({
  DataGrid: ({
    rows = [],
    onRowSelectionModelChange,
  }: {
    rows?: { id: number; name: string }[];
    onRowSelectionModelChange?: (model: { type: 'include'; ids: Set<number> }) => void;
  }) => (
    <div role="grid">
      {rows.map((row) => (
        <button
          key={row.id}
          type="button"
          onClick={() => {
            selected.add(row.id);
            onRowSelectionModelChange?.({ type: 'include', ids: new Set(selected) });
          }}
        >
          {`Select ${row.name}`}
        </button>
      ))}
    </div>
  ),
}));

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
import { ADMIN, OPERATOR, asUser } from '../test/permissions';

const makeSwitch = (id: number, name: string, isActive = true): Switch => ({
  id,
  name,
  ip_address: `10.0.0.${id}`,
  username: 'admin',
  device_type: 'cisco_ios',
  port: 22,
  is_active: isActive,
  last_scan: null,
  auth_method: 'password',
  has_ssh_key: false,
});

const SWITCHES = [makeSwitch(1, 'sw-1'), makeSwitch(2, 'sw-2'), makeSwitch(3, 'sw-off', false)];

const renderAs = (user: PermissionsUser, ui: ReactElement) => {
  const Perm = asUser(user);
  return rtlRender(
    <ToastProvider>
      <Perm>{ui}</Perm>
    </ToastProvider>,
  );
};

// A user who can edit switches (so the grid has checkboxes) but not scan.
const WRITER_NO_SCAN: PermissionsUser = {
  ...OPERATOR,
  permissions: (OPERATOR.permissions ?? []).filter((p) => p !== 'scan:trigger'),
};

beforeEach(() => {
  selected.clear();
  vi.mocked(usePolling).mockReturnValue({
    data: SWITCHES,
    loading: false,
    error: null,
    refetch: vi.fn(),
  } as unknown as ReturnType<typeof usePolling>);
});

afterEach(() => {
  vi.clearAllMocks();
});

const scanSelectedButton = () => screen.getByRole('button', { name: /scan selected switches/i });

describe('Switches - Scan selected', () => {
  it('is not shown without a selection', () => {
    renderAs(ADMIN, <Switches scanning={false} handleScan={vi.fn()} />);
    expect(screen.queryByRole('button', { name: /scan selected switches/i })).not.toBeInTheDocument();
  });

  it('scans only the selected switches', async () => {
    const user = userEvent.setup();
    const handleScan = vi.fn().mockResolvedValue(undefined);
    renderAs(ADMIN, <Switches scanning={false} handleScan={handleScan} />);

    await user.click(screen.getByRole('button', { name: 'Select sw-1' }));
    await user.click(screen.getByRole('button', { name: 'Select sw-2' }));
    await user.click(scanSelectedButton());

    expect(handleScan).toHaveBeenCalledTimes(1);
    expect(handleScan).toHaveBeenCalledWith({ switchIds: [1, 2] });
  });

  it('leaves disabled switches out of the scope', async () => {
    const user = userEvent.setup();
    const handleScan = vi.fn().mockResolvedValue(undefined);
    renderAs(ADMIN, <Switches scanning={false} handleScan={handleScan} />);

    await user.click(screen.getByRole('button', { name: 'Select sw-2' }));
    await user.click(screen.getByRole('button', { name: 'Select sw-off' }));
    await user.click(scanSelectedButton());

    expect(handleScan).toHaveBeenCalledWith({ switchIds: [2] });
  });

  it('is disabled when only disabled switches are selected', async () => {
    const user = userEvent.setup();
    renderAs(ADMIN, <Switches scanning={false} handleScan={vi.fn()} />);

    await user.click(screen.getByRole('button', { name: 'Select sw-off' }));

    expect(scanSelectedButton()).toBeDisabled();
  });

  it('is disabled while a scan runs', async () => {
    const user = userEvent.setup();
    renderAs(ADMIN, <Switches scanning handleScan={vi.fn()} />);

    await user.click(screen.getByRole('button', { name: 'Select sw-1' }));

    expect(scanSelectedButton()).toBeDisabled();
  });

  it('is hidden from a user without scan:trigger', async () => {
    const user = userEvent.setup();
    renderAs(WRITER_NO_SCAN, <Switches scanning={false} handleScan={vi.fn()} />);

    await user.click(screen.getByRole('button', { name: 'Select sw-1' }));

    // The selection bar is there (Mark rotated), Scan selected is not.
    expect(screen.getByRole('button', { name: /mark selected switches rotated/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /scan selected switches/i })).not.toBeInTheDocument();
  });
});
