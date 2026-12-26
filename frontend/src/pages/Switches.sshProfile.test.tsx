// SSH profile select in the Add/Edit switch dialog, and the warning chip on
// the switch list for a switch that is not on the strict profile.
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

const strictSwitch: Switch = {
  id: 7,
  name: 'core-1',
  ip_address: '10.0.0.7',
  username: 'netops',
  device_type: 'cisco_ios',
  port: 22,
  is_active: true,
  last_scan: null,
  auth_method: 'password',
  has_ssh_key: false,
  ssh_profile: 'strict',
};

const compatSwitch: Switch = {
  ...strictSwitch,
  id: 8,
  name: 'old-1',
  ip_address: '10.0.0.8',
  ssh_profile: 'compat',
};

const dellSwitch: Switch = {
  ...strictSwitch,
  id: 9,
  name: 'dell-1',
  ip_address: '10.0.0.9',
  device_type: 'dell_os10',
};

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

async function pickProfile(dialog: HTMLElement, option: RegExp) {
  const user = userEvent.setup({ delay: null });
  await user.click(within(dialog).getByRole('combobox', { name: /ssh profile/i }));
  await user.click(await screen.findByRole('option', { name: option }));
}

beforeEach(() => {
  localStorage.setItem('netmapper.tour_seen.switches', '1');
  mockXsViewport();
});

afterEach(() => {
  vi.clearAllMocks();
});

describe('<Switches /> - SSH profile', () => {
  it('defaults to strict with the recommended help text', { timeout: 15000 }, async () => {
    renderWith([strictSwitch]);
    const dialog = await openEdit('core-1');
    expect(within(dialog).getByRole('combobox', { name: /ssh profile/i })).toHaveTextContent(
      /strict \(recommended\)/i,
    );
    expect(within(dialog).getByText(/modern ciphers and macs only/i)).toBeInTheDocument();

    fireEvent.click(within(dialog).getByRole('button', { name: /^update$/i }));
    await waitFor(() => {
      expect(switchApi.update).toHaveBeenCalledTimes(1);
    });
    // Unchanged profile is not sent.
    expect(vi.mocked(switchApi.update).mock.calls[0][1]).not.toHaveProperty('ssh_profile');
  });

  it('sends compat when the admin picks it', { timeout: 15000 }, async () => {
    renderWith([strictSwitch]);
    const dialog = await openEdit('core-1');
    await pickProfile(dialog, /^compat/i);
    expect(within(dialog).getByText(/older switches/i)).toBeInTheDocument();

    fireEvent.click(within(dialog).getByRole('button', { name: /^update$/i }));
    await waitFor(() => {
      expect(switchApi.update).toHaveBeenCalledWith(
        7,
        expect.objectContaining({ ssh_profile: 'compat', port: 22 }),
      );
    });
  });

  it('warns about clear text for telnet and moves port 22 to 23', { timeout: 15000 }, async () => {
    renderWith([strictSwitch]);
    const dialog = await openEdit('core-1');
    await pickProfile(dialog, /^telnet/i);

    expect(within(dialog).getByTestId('ssh-profile-telnet-warning')).toHaveTextContent(
      /clear text/i,
    );
    expect(within(dialog).getByLabelText(/^port/i)).toHaveValue(23);

    fireEvent.click(within(dialog).getByRole('button', { name: /^update$/i }));
    await waitFor(() => {
      expect(switchApi.update).toHaveBeenCalledWith(
        7,
        expect.objectContaining({ ssh_profile: 'telnet', port: 23 }),
      );
    });
  });

  it('disables telnet for a device type without a Telnet driver', { timeout: 15000 }, async () => {
    const user = userEvent.setup({ delay: null });
    renderWith([dellSwitch]);
    const dialog = await openEdit('dell-1');
    await user.click(within(dialog).getByRole('combobox', { name: /ssh profile/i }));
    const telnet = await screen.findByRole('option', { name: /^telnet/i });
    expect(telnet).toHaveAttribute('aria-disabled', 'true');
  });

  it('shows a warning chip on the list only for non-strict switches', { timeout: 15000 }, async () => {
    renderWith([strictSwitch, compatSwitch]);
    const chips = await screen.findAllByTestId('ssh-profile-chip');
    expect(chips).toHaveLength(1);
    expect(chips[0]).toHaveAttribute('data-profile', 'compat');
    expect(chips[0]).toHaveTextContent(/compat/i);
  });
});
