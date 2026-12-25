// Tests for the DhcpSources Settings sub-tab.
//
// DhcpSources.tsx is a moderately complex admin surface: it lists
// dhcp_sources rows, drives an add/edit dialog, tests connectivity, and
// triggers a manual lease refresh. Coverage focus:
//   - Initial fetch wires both listing + kinds endpoints.
//   - Empty state renders when the list is empty.
//   - Rows render with kind chip + name + hostname:port.
//   - Add flow opens the dialog with a provider-kind selector.
//   - Test-connection surfaces both success and failure messages.
//   - Refresh-leases surfaces the returned count.
//   - Delete calls dhcpSourceApi.remove after confirm.

import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../services/api', () => ({
  dhcpSourceApi: {
    list: vi.fn(),
    kinds: vi.fn(),
    create: vi.fn(),
    update: vi.fn(),
    remove: vi.fn(),
    test: vi.fn(),
    refresh: vi.fn(),
  },
  sshHostKeyApi: {
    getForDhcpSource: vi.fn(),
    trust: vi.fn(),
    forget: vi.fn(),
    probeDhcpSource: vi.fn(),
  },
}));

vi.mock('date-fns', async () => {
  const actual = await vi.importActual<typeof import('date-fns')>('date-fns');
  return { ...actual, formatDistanceToNow: () => '5 minutes ago' };
});

import { DhcpSources } from './DhcpSources';
import { dhcpSourceApi, sshHostKeyApi } from '../services/api';
import type { DhcpSource } from '../types';

const mockedList = vi.mocked(dhcpSourceApi.list);
const mockedKinds = vi.mocked(dhcpSourceApi.kinds);
const mockedTest = vi.mocked(dhcpSourceApi.test);
const mockedRefresh = vi.mocked(dhcpSourceApi.refresh);
const mockedRemove = vi.mocked(dhcpSourceApi.remove);

const _row = (overrides: Partial<DhcpSource> = {}): DhcpSource => ({
  id: 1,
  name: 'core-kea',
  kind: 'kea',
  hostname: 'kea.example.test',
  port: 8000,
  username: 'ops',
  has_password: false,
  transport: null,
  extra: null,
  is_active: true,
  last_seen: null,
  last_error: null,
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
  ...overrides,
});

beforeEach(() => {
  mockedKinds.mockResolvedValue({
    kinds: [
      'kea',
      'windows',
      'dhcpd',
      'mikrotik',
      'aruba_ssh',
      'cisco_ssh',
      'openwrt_ssh',
    ],
  });
});

afterEach(() => {
  vi.clearAllMocks();
});

describe('<DhcpSources /> - Settings sub-tab', () => {
  it('renders the DHCP Sources header + Add Source button', async () => {
    mockedList.mockResolvedValueOnce([]);
    render(<DhcpSources />);
    expect(await screen.findByText('DHCP Sources')).toBeInTheDocument();
    // Button is inside a Tooltip and the visible text is "Add Source".
    // Tooltip label + button label both render the string so allow >= 1.
    expect(screen.getAllByText('Add Source').length).toBeGreaterThan(0);
  });

  it('fetches sources and provider kinds on mount', async () => {
    mockedList.mockResolvedValueOnce([]);
    render(<DhcpSources />);
    await waitFor(() => expect(mockedList).toHaveBeenCalledTimes(1));
    expect(mockedKinds).toHaveBeenCalledTimes(1);
  });

  it('renders the empty-state cell when no rows exist', async () => {
    mockedList.mockResolvedValueOnce([]);
    render(<DhcpSources />);
    // Multiple DOM ancestors match the flexible matcher (Typography wraps
    // the string with a nested <strong>). Take the innermost via findAll.
    const matches = await screen.findAllByText((_content, element) =>
      (element?.textContent ?? '').startsWith('No DHCP sources configured')
    );
    expect(matches.length).toBeGreaterThan(0);
  });

  it('renders one row per source with kind chip and hostname:port', async () => {
    mockedList.mockResolvedValueOnce([
      _row({ id: 1, name: 'core-kea' }),
      _row({ id: 2, name: 'branch-windows', kind: 'windows', hostname: 'dc01' }),
    ]);
    render(<DhcpSources />);

    expect(await screen.findByText('core-kea')).toBeInTheDocument();
    expect(screen.getByText('branch-windows')).toBeInTheDocument();
    // Hostname + port render inside a <code>; matchers can find both an
    // enclosing element AND the code node, so allow multiple hits.
    expect(
      screen.getAllByText(
        (_content, element) => element?.textContent === 'kea.example.test:8000'
      ).length
    ).toBeGreaterThan(0);
    expect(
      screen.getAllByText(
        (_content, element) => element?.textContent === 'dc01:8000'
      ).length
    ).toBeGreaterThan(0);
    // Kind chip labels.
    expect(screen.getAllByText('kea').length).toBeGreaterThan(0);
    expect(screen.getAllByText('windows').length).toBeGreaterThan(0);
  });

  it('surfaces the API error banner when list() throws', async () => {
    mockedList.mockRejectedValueOnce(new Error('backend down'));
    render(<DhcpSources />);
    expect(await screen.findByText(/backend down/i)).toBeInTheDocument();
  });

  it('lists the loaded provider kinds in the help copy', async () => {
    mockedList.mockResolvedValueOnce([]);
    render(<DhcpSources />);
    await waitFor(() => expect(mockedKinds).toHaveBeenCalled());
    const kindsMatches = await screen.findAllByText((_content, element) =>
      (element?.textContent ?? '').includes('aruba_ssh')
    );
    expect(kindsMatches.length).toBeGreaterThan(0);
  });

  it('Add Source opens a dialog with the provider kind field', async () => {
    mockedList.mockResolvedValueOnce([]);
    const user = userEvent.setup();
    render(<DhcpSources />);

    const addBtns = await screen.findAllByText('Add Source');
    // The clickable is the last match (the actual <Button>).
    await user.click(addBtns[addBtns.length - 1]);

    // The dialog title is "Add DHCP Source" or similar; look up the
    // provider-kind field which is unique inside it.
    expect(await screen.findByLabelText(/provider kind/i)).toBeInTheDocument();
  });

  it('successful test_connection surfaces the returned detail', async () => {
    mockedList.mockResolvedValueOnce([_row()]);
    mockedTest.mockResolvedValueOnce({
      ok: true,
      detail: 'Connected. 42 lease(s) returned.',
    });
    const user = userEvent.setup();
    render(<DhcpSources />);

    await screen.findByText('core-kea');
    const row = screen.getByText('core-kea').closest('tr');
    if (!row) throw new Error('row not found');
    const testBtn = within(row as HTMLElement).getAllByRole('button')[0];
    // Every action button in the row has a tooltip; the first icon is Test.
    await user.click(testBtn);

    await waitFor(() =>
      expect(screen.getByText(/42 lease/i)).toBeInTheDocument()
    );
  });

  it('failed test_connection surfaces the returned failure detail', async () => {
    mockedList.mockResolvedValueOnce([_row()]);
    mockedTest.mockResolvedValueOnce({
      ok: false,
      detail: 'SSH authentication failed',
    });
    const user = userEvent.setup();
    render(<DhcpSources />);

    await screen.findByText('core-kea');
    const row = screen.getByText('core-kea').closest('tr');
    if (!row) throw new Error('row not found');
    const testBtn = within(row as HTMLElement).getAllByRole('button')[0];
    await user.click(testBtn);

    await waitFor(() =>
      expect(
        screen.getByText(/ssh authentication failed/i)
      ).toBeInTheDocument()
    );
  });

  it('refresh-leases reports the count returned by the backend', async () => {
    mockedList.mockResolvedValueOnce([_row()]);
    // Second list() after successful refresh -> return the same row unchanged.
    mockedList.mockResolvedValueOnce([_row()]);
    mockedRefresh.mockResolvedValueOnce({
      leases_fetched: 17,
      source: 'kea',
    });
    const user = userEvent.setup();
    render(<DhcpSources />);

    await screen.findByText('core-kea');
    const row = screen.getByText('core-kea').closest('tr');
    if (!row) throw new Error('row not found');

    // The refresh-leases action is the second icon button in the row
    // (Test = 0, RefreshLeases = 1). We drive it by role + count.
    const buttons = within(row as HTMLElement).getAllByRole('button');
    // The button count is stable: Test, RefreshLeases, Edit, ToggleActive,
    // Delete. RefreshLeases is index 1.
    await user.click(buttons[1]);

    await waitFor(() => {
      const hits = screen.getAllByText((_content, element) =>
        (element?.textContent ?? '').includes('17 lease(s)')
      );
      expect(hits.length).toBeGreaterThan(0);
    });
  });

  it('delete row calls dhcpSourceApi.remove after confirm', async () => {
    mockedList.mockResolvedValueOnce([_row({ id: 1, name: 'core-kea' })]);
    mockedRemove.mockResolvedValueOnce(undefined as never);

    const user = userEvent.setup();
    const confirmStub = vi.spyOn(window, 'confirm').mockReturnValue(true);

    render(<DhcpSources />);
    await screen.findByText('core-kea');

    const row = screen.getByText('core-kea').closest('tr');
    if (!row) throw new Error('row not found');
    // Delete = last action button in the row.
    const buttons = within(row as HTMLElement).getAllByRole('button');
    await user.click(buttons[buttons.length - 1]);

    expect(confirmStub).toHaveBeenCalled();
    await waitFor(() => expect(mockedRemove).toHaveBeenCalledWith(1));
    confirmStub.mockRestore();
  });
});

describe('<DhcpSources /> - SSH host key', () => {
  const HOST_KEY = {
    id: 3,
    host: 'dhcp.example.test',
    port: 22,
    status: 'trusted' as const,
    key_type: 'ssh-ed25519',
    fingerprint_sha256: 'SHA256:dhcpKey',
    public_key_openssh: 'ssh-ed25519 AAAA',
    trust_source: 'first_use' as const,
    trusted_at: null,
    trusted_by: 'system',
    first_seen_at: null,
    last_seen_at: null,
    pending: null,
  };

  it('offers the Host key button only for sources that use SSH', async () => {
    mockedList.mockResolvedValueOnce([
      _row({ id: 1, name: 'core-kea', uses_ssh: false }),
      _row({ id: 2, name: 'isc-dhcpd', kind: 'dhcpd', hostname: 'dhcp.example.test', port: 22, uses_ssh: true }),
    ]);
    vi.mocked(sshHostKeyApi.getForDhcpSource).mockResolvedValue(HOST_KEY);
    render(<DhcpSources />);
    await screen.findByText('isc-dhcpd');
    expect(screen.queryByRole('button', { name: 'SSH host key of core-kea' })).toBeNull();

    await userEvent.click(screen.getByRole('button', { name: 'SSH host key of isc-dhcpd' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/SSH host key: isc-dhcpd/)).toBeInTheDocument();
    expect(await within(dialog).findByTestId('ssh-host-key-fingerprint')).toHaveTextContent(
      'SHA256:dhcpKey',
    );
    expect(sshHostKeyApi.getForDhcpSource).toHaveBeenCalledWith(2);
  });

  it('a host key error code gets its own chip that opens the key dialog', async () => {
    mockedList.mockResolvedValueOnce([
      _row({
        id: 2,
        name: 'isc-dhcpd',
        kind: 'dhcpd',
        uses_ssh: true,
        last_error: 'SSH host key changed',
        last_error_code: 'ssh_host_key_changed',
      }),
    ]);
    vi.mocked(sshHostKeyApi.getForDhcpSource).mockResolvedValue({
      ...HOST_KEY,
      status: 'changed',
      pending: {
        key_type: 'ssh-rsa',
        fingerprint_sha256: 'SHA256:newKey',
        reason: 'changed',
        first_seen_at: null,
        last_seen_at: null,
        seen_count: 2,
        public_key_openssh: 'ssh-rsa BBBB',
      },
    });
    render(<DhcpSources />);
    const chip = await screen.findByTestId('dhcp-host-key-error-2');
    expect(chip).toHaveTextContent('Host key');
    await userEvent.click(chip);
    const dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByTestId('ssh-host-key-presented-fp')).toHaveTextContent(
      'SHA256:newKey',
    );
  });
});
