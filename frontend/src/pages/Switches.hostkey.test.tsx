// Switches page, SSH host key parts:
//   - a chip for a switch whose key changed or is not trusted, which opens
//     the switch detail page (the link from a refused scan to the fix);
//   - add switch refused by the host key check (409): shows the fingerprint,
//     and for users who may manage keys "Trust and retry".

import { fireEvent, render as rtlRender, screen, waitFor, within } from '@testing-library/react';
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
  sshHostKeyApi: {
    list: vi.fn(),
    trust: vi.fn(),
  },
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

import { Switches } from './Switches';
import { ToastProvider } from '../components/ToastProvider';
import { usePolling } from '../hooks/usePolling';
import { sshHostKeyApi, switchApi } from '../services/api';
import { ApiError } from '../services/client';
import type { Switch, SshHostKey } from '../types';

const render = (ui: ReactElement) => rtlRender(<ToastProvider>{ui}</ToastProvider>);
const noop = async () => {};

const PRESENTED = 'SHA256:presentedPresentedPresented';

function sw(over: Partial<Switch>): Switch {
  return {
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
    ...over,
  };
}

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

describe('Switches: host key chip', () => {
  it('shows a chip for changed and unknown keys only, and opens the detail', async () => {
    setRows([
      sw({ id: 1, name: 'ok-sw', ssh_host_key_status: 'trusted' }),
      sw({ id: 2, name: 'changed-sw', ssh_host_key_status: 'changed' }),
      sw({ id: 3, name: 'unknown-sw', ssh_host_key_status: 'unknown' }),
      sw({ id: 4, name: 'snmp-sw', ssh_host_key_status: 'not_applicable' }),
    ]);
    const onNavigateToDetail = vi.fn();
    render(
      <Switches scanning={false} handleScan={noop} onNavigateToDetail={onNavigateToDetail} />,
    );
    const chips = await screen.findAllByTestId('ssh-host-key-chip');
    expect(chips).toHaveLength(2);
    expect(chips[0]).toHaveTextContent('Key changed');
    expect(chips[1]).toHaveTextContent('Key untrusted');
    await userEvent.click(chips[0]);
    expect(onNavigateToDetail).toHaveBeenCalledWith(2);
  });
});

async function submitNewSwitch() {
  await userEvent.click(screen.getByRole('button', { name: /^add switch$/i }));
  const dialog = await screen.findByRole('dialog');
  fireEvent.change(within(dialog).getByLabelText(/^name/i), { target: { value: 'new-sw' } });
  fireEvent.change(within(dialog).getByLabelText(/ip address/i), { target: { value: '10.0.0.9' } });
  fireEvent.change(within(dialog).getByLabelText(/^username/i), { target: { value: 'admin' } });
  fireEvent.change(within(dialog).getByLabelText(/^password/i), { target: { value: 'secret' } });
  await userEvent.click(within(dialog).getByRole('button', { name: /^add$/i }));
  return dialog;
}

const REFUSAL_409 = () =>
  new ApiError('Request failed with status 409', 409, {
    detail: {
      code: 'ssh_host_key_unknown',
      message: 'No SSH host key is trusted for 10.0.0.9:22.',
      host: '10.0.0.9',
      port: 22,
      key_type: 'ssh-ed25519',
      fingerprint: PRESENTED,
      trusted_fingerprint: null,
    },
  });

const PENDING_ROW: SshHostKey = {
  id: 11,
  host: '10.0.0.9',
  port: 22,
  status: 'unknown',
  key_type: null,
  fingerprint_sha256: null,
  public_key_openssh: null,
  trust_source: null,
  trusted_at: null,
  trusted_by: null,
  first_seen_at: null,
  last_seen_at: null,
  pending: {
    key_type: 'ssh-ed25519',
    fingerprint_sha256: PRESENTED,
    reason: 'unknown',
    first_seen_at: null,
    last_seen_at: null,
    seen_count: 1,
    public_key_openssh: 'ssh-ed25519 AAAA',
  },
};

describe('Switches: add switch refused by the host key check', () => {
  beforeEach(() => setRows([]));

  it('admin: shows the fingerprint, trusts it and submits again', async () => {
    vi.mocked(switchApi.create)
      .mockRejectedValueOnce(REFUSAL_409())
      .mockResolvedValueOnce(sw({ id: 9, name: 'new-sw', ip_address: '10.0.0.9' }));
    vi.mocked(sshHostKeyApi.list).mockResolvedValue([
      { ...PENDING_ROW, id: 10, port: 2222 },
      PENDING_ROW,
    ]);
    vi.mocked(sshHostKeyApi.trust).mockResolvedValue({ ...PENDING_ROW, status: 'trusted' });

    render(<Switches scanning={false} handleScan={noop} canManageSshHostKeys />);
    const dialog = await submitNewSwitch();

    const block = await within(dialog).findByTestId('add-switch-host-key-refusal');
    expect(within(block).getByTestId('add-switch-presented-fp')).toHaveTextContent(PRESENTED);
    expect(block).toHaveTextContent('10.0.0.9:22');

    await userEvent.click(within(block).getByRole('button', { name: /trust and retry/i }));
    await waitFor(() => expect(sshHostKeyApi.list).toHaveBeenCalledWith({ host: '10.0.0.9' }));
    // The row of the same port, with the same pending fingerprint.
    await waitFor(() => expect(sshHostKeyApi.trust).toHaveBeenCalledWith(11, PRESENTED));
    await waitFor(() => expect(switchApi.create).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  });

  it('admin: the pending key changed meanwhile, nothing is trusted', async () => {
    vi.mocked(switchApi.create).mockRejectedValueOnce(REFUSAL_409());
    vi.mocked(sshHostKeyApi.list).mockResolvedValue([
      { ...PENDING_ROW, pending: { ...PENDING_ROW.pending!, fingerprint_sha256: 'SHA256:other' } },
    ]);
    render(<Switches scanning={false} handleScan={noop} canManageSshHostKeys />);
    const dialog = await submitNewSwitch();
    const block = await within(dialog).findByTestId('add-switch-host-key-refusal');
    await userEvent.click(within(block).getByRole('button', { name: /trust and retry/i }));
    expect(await within(dialog).findByText(/no longer pending/i)).toBeInTheDocument();
    expect(sshHostKeyApi.trust).not.toHaveBeenCalled();
    expect(switchApi.create).toHaveBeenCalledTimes(1);
  });

  it('operator: no trust button, asks for an admin', async () => {
    vi.mocked(switchApi.create).mockRejectedValueOnce(REFUSAL_409());
    render(<Switches scanning={false} handleScan={noop} />);
    const dialog = await submitNewSwitch();
    const block = await within(dialog).findByTestId('add-switch-host-key-refusal');
    expect(within(block).getByTestId('add-switch-presented-fp')).toHaveTextContent(PRESENTED);
    expect(within(block).queryByRole('button', { name: /trust and retry/i })).toBeNull();
    expect(block).toHaveTextContent(/ask an admin/i);
  });
});
