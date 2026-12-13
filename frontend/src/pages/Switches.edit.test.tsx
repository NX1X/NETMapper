// Edit Switch dialog tests.
// The API never returns stored credentials, username or port. An edit must
// not ask for them again: blank fields are left out of the PUT body, and the
// server keeps the stored values.
//
// The DataGrid does not render rows in jsdom, so these tests use the xs
// viewport, where the page renders one card (with an Edit button) per switch.

import {
  fireEvent,
  render as rtlRender,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ReactElement } from 'react';
import { Switches } from './Switches';
import { ToastProvider } from '../components/ToastProvider';
import type { Switch } from '../types';

const render = (ui: ReactElement) => rtlRender(<ToastProvider>{ui}</ToastProvider>);

vi.mock('../services/api', () => ({
  switchApi: {
    getAll: vi.fn().mockResolvedValue([]),
    create: vi.fn().mockResolvedValue({}),
    update: vi.fn().mockResolvedValue({}),
    delete: vi.fn().mockResolvedValue({}),
  },
  switchImportApi: {
    dryRun: vi.fn(),
    commit: vi.fn(),
  },
  ApiError: class ApiError extends Error {
    status: number;
    data: unknown;
    constructor(message: string, status: number, data?: unknown) {
      super(message);
      this.status = status;
      this.data = data;
    }
  },
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

import { usePolling } from '../hooks/usePolling';
import { switchApi } from '../services/api';

const noop = async () => {};

// The list API returns no username, port or secrets.
const passwordSwitch = {
  id: 7,
  name: 'core-1',
  ip_address: '10.0.0.7',
  device_type: 'cisco_ios',
  is_active: true,
  last_scan: null,
  auth_method: 'password',
  has_ssh_key: false,
} as unknown as Switch;

const keySwitch = {
  ...passwordSwitch,
  id: 8,
  name: 'edge-1',
  ip_address: '10.0.0.8',
  auth_method: 'ssh_key',
  has_ssh_key: true,
} as unknown as Switch;

function mockXsViewport() {
  Object.defineProperty(window, 'matchMedia', {
    writable: true,
    value: vi.fn((query: string) => ({
      matches: query.includes('max-width'),
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })),
  });
}

function renderWith(switches: Switch[]) {
  vi.mocked(usePolling).mockReturnValue({
    data: switches,
    loading: false,
    error: null,
    refetch: vi.fn(),
  });
  render(<Switches scanning={false} handleScan={noop} />);
}

async function openEdit(name: string) {
  fireEvent.click(await screen.findByRole('button', { name: `Edit switch ${name}` }));
  return screen.findByRole('dialog');
}

beforeEach(() => {
  localStorage.setItem('netmapper.tour_seen.switches', '1');
  mockXsViewport();
});

afterEach(() => {
  vi.clearAllMocks();
});

describe('<Switches /> - edit dialog', () => {
  it('saves without re-entering password, username or port', { timeout: 15000 }, async () => {
    renderWith([passwordSwitch]);
    const dialog = await openEdit('core-1');

    expect(within(dialog).getByText(/leave blank to keep existing password/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/leave blank to keep the stored username/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/leave blank to keep the stored device type/i)).toBeInTheDocument();

    fireEvent.click(within(dialog).getByRole('button', { name: /^update$/i }));

    await waitFor(() => {
      expect(switchApi.update).toHaveBeenCalledTimes(1);
    });
    const [id, body] = vi.mocked(switchApi.update).mock.calls[0];
    expect(id).toBe(7);
    expect(body).toEqual({
      name: 'core-1',
      ip_address: '10.0.0.7',
      device_type: 'cisco_ios',
      auth_method: 'password',
    });
  });

  it('sends a new password when one is typed', { timeout: 15000 }, async () => {
    const user = userEvent.setup({ delay: null });
    renderWith([passwordSwitch]);
    const dialog = await openEdit('core-1');

    await user.type(within(dialog).getByLabelText(/^password/i), 'new-secret');
    fireEvent.click(within(dialog).getByRole('button', { name: /^update$/i }));

    await waitFor(() => {
      expect(switchApi.update).toHaveBeenCalledWith(
        7,
        expect.objectContaining({ password: 'new-secret' }),
      );
    });
  });

  it('keeps a stored SSH key without asking for it again', { timeout: 15000 }, async () => {
    renderWith([keySwitch]);
    const dialog = await openEdit('edge-1');

    expect(within(dialog).getByText(/ssh key is stored securely/i)).toBeInTheDocument();
    expect(within(dialog).queryByLabelText(/ssh private key/i)).not.toBeInTheDocument();

    fireEvent.click(within(dialog).getByRole('button', { name: /^update$/i }));

    await waitFor(() => {
      expect(switchApi.update).toHaveBeenCalledTimes(1);
    });
    const body = vi.mocked(switchApi.update).mock.calls[0][1];
    expect(body.auth_method).toBe('ssh_key');
    expect(body).not.toHaveProperty('ssh_key_private');
    expect(body).not.toHaveProperty('ssh_key_passphrase');
  });

  it('asks for a key when a password switch moves to SSH key auth', { timeout: 15000 }, async () => {
    const user = userEvent.setup({ delay: null });
    renderWith([passwordSwitch]);
    const dialog = await openEdit('core-1');

    await user.click(within(dialog).getByRole('radio', { name: /ssh key/i }));

    // No key is stored, so the key field shows at once.
    expect(within(dialog).queryByText(/ssh key is stored securely/i)).not.toBeInTheDocument();
    expect(within(dialog).getByLabelText(/ssh private key/i)).toBeInTheDocument();

    fireEvent.click(within(dialog).getByRole('button', { name: /^update$/i }));
    expect(
      await within(dialog).findByText(/enter the new ssh private key/i),
    ).toBeInTheDocument();
    expect(switchApi.update).not.toHaveBeenCalled();

    const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----';
    fireEvent.change(within(dialog).getByLabelText(/ssh private key/i), {
      target: { value: pem },
    });
    fireEvent.click(within(dialog).getByRole('button', { name: /^update$/i }));

    await waitFor(() => {
      expect(switchApi.update).toHaveBeenCalledWith(
        7,
        expect.objectContaining({ auth_method: 'ssh_key', ssh_key_private: pem }),
      );
    });
  });
});
