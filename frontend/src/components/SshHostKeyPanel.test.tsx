// SshHostKeyPanel tests: every status, the stored vs presented fingerprints,
// trust posts the fingerprint the admin saw, forget asks first, buttons only
// for users who may manage keys, and clear messages for 409 / 502 / 504.

import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../services/api', () => ({
  sshHostKeyApi: {
    getForSwitch: vi.fn(),
    getForDhcpSource: vi.fn(),
    trust: vi.fn(),
    forget: vi.fn(),
    probeSwitch: vi.fn(),
    probeDhcpSource: vi.fn(),
  },
}));

import { SshHostKeyPanel } from './SshHostKeyPanel';
import { sshHostKeyApi } from '../services/api';
import { ApiError } from '../services/client';
import type { SshHostKey } from '../types';

const STORED = 'SHA256:storedStoredStoredStoredStoredStoredStor';
const PRESENTED = 'SHA256:presentedPresentedPresentedPresentedPre';

function key(over: Partial<SshHostKey> = {}): SshHostKey {
  return {
    id: 7,
    host: '10.0.0.1',
    port: 22,
    status: 'trusted',
    key_type: 'ssh-ed25519',
    fingerprint_sha256: STORED,
    public_key_openssh: 'ssh-ed25519 AAAA',
    trust_source: 'first_use',
    trusted_at: '2026-12-01T10:00:00Z',
    trusted_by: 'system',
    first_seen_at: '2026-12-01T10:00:00Z',
    last_seen_at: '2026-12-20T10:00:00Z',
    pending: null,
    ...over,
  };
}

const CHANGED = key({
  status: 'changed',
  pending: {
    key_type: 'ssh-rsa',
    fingerprint_sha256: PRESENTED,
    reason: 'changed',
    first_seen_at: '2026-12-22T10:00:00Z',
    last_seen_at: '2026-12-23T10:00:00Z',
    seen_count: 3,
    public_key_openssh: 'ssh-rsa BBBB',
  },
});

const UNKNOWN = key({
  status: 'unknown',
  key_type: null,
  fingerprint_sha256: null,
  public_key_openssh: null,
  trust_source: null,
  trusted_at: null,
  trusted_by: null,
  pending: {
    key_type: 'ssh-ed25519',
    fingerprint_sha256: PRESENTED,
    reason: 'unknown',
    first_seen_at: '2026-12-22T10:00:00Z',
    last_seen_at: '2026-12-23T10:00:00Z',
    seen_count: 1,
    public_key_openssh: 'ssh-ed25519 CCCC',
  },
});

const NONE = key({
  id: null,
  status: 'none',
  key_type: null,
  fingerprint_sha256: null,
  public_key_openssh: null,
  trust_source: null,
  trusted_at: null,
  trusted_by: null,
  first_seen_at: null,
  last_seen_at: null,
});

const SWITCH = { kind: 'switch' as const, id: 42 };

afterEach(() => {
  vi.clearAllMocks();
});

async function renderPanel(k: SshHostKey, canManage = true) {
  vi.mocked(sshHostKeyApi.getForSwitch).mockResolvedValue(k);
  const view = render(<SshHostKeyPanel target={SWITCH} canManage={canManage} />);
  if (k.status !== 'not_applicable') {
    await screen.findByTestId('ssh-host-key-status');
  } else {
    await waitFor(() => expect(sshHostKeyApi.getForSwitch).toHaveBeenCalled());
  }
  return view;
}

describe('SshHostKeyPanel states', () => {
  it('trusted: status, key type, fingerprint and trust source', async () => {
    await renderPanel(key());
    expect(screen.getByTestId('ssh-host-key-status')).toHaveTextContent('Trusted');
    expect(screen.getByText('ssh-ed25519')).toBeInTheDocument();
    expect(screen.getByTestId('ssh-host-key-fingerprint')).toHaveTextContent(STORED);
    expect(screen.getByText(/Trusted on first use \(system\)/)).toBeInTheDocument();
    expect(screen.queryByTestId('ssh-host-key-pending')).toBeNull();
    // Nothing pending: no trust button, but forget and fetch.
    expect(screen.queryByRole('button', { name: /trust this key/i })).toBeNull();
    expect(screen.getByRole('button', { name: /forget key/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /fetch key now/i })).toBeInTheDocument();
  });

  it('changed: shows stored and presented fingerprints side by side', async () => {
    await renderPanel(CHANGED);
    expect(screen.getByTestId('ssh-host-key-status')).toHaveTextContent('Key changed');
    const pending = screen.getByTestId('ssh-host-key-pending');
    expect(within(pending).getByText(/presented a different key/i)).toBeInTheDocument();
    expect(within(pending).getByTestId('ssh-host-key-stored-fp')).toHaveTextContent(STORED);
    expect(within(pending).getByTestId('ssh-host-key-presented-fp')).toHaveTextContent(
      PRESENTED,
    );
    expect(within(pending).getByText(/Seen 3 times/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /trust this key/i })).toBeInTheDocument();
  });

  it('unknown: no stored key, presented key pending', async () => {
    await renderPanel(UNKNOWN);
    expect(screen.getByTestId('ssh-host-key-status')).toHaveTextContent('Not trusted yet');
    const pending = screen.getByTestId('ssh-host-key-pending');
    expect(within(pending).getByText(/not trusted yet/i)).toBeInTheDocument();
    expect(within(pending).getByTestId('ssh-host-key-stored-fp')).toHaveTextContent('None');
    expect(within(pending).getByTestId('ssh-host-key-presented-fp')).toHaveTextContent(
      PRESENTED,
    );
  });

  it('none: explains that no key is stored, only fetch is offered', async () => {
    await renderPanel(NONE);
    expect(screen.getByTestId('ssh-host-key-status')).toHaveTextContent('No key stored');
    expect(screen.getByText(/has not stored a key/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /forget key/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /trust this key/i })).toBeNull();
    expect(screen.getByRole('button', { name: /fetch key now/i })).toBeInTheDocument();
  });

  it('not_applicable: renders nothing', async () => {
    const { container } = await renderPanel(key({ status: 'not_applicable', id: null }));
    await waitFor(() => expect(container.querySelector('[data-testid="ssh-host-key-panel"]')).toBeNull());
    expect(container).toBeEmptyDOMElement();
  });

  it('loads a DHCP source key from its own endpoint', async () => {
    vi.mocked(sshHostKeyApi.getForDhcpSource).mockResolvedValue(key());
    render(<SshHostKeyPanel target={{ kind: 'dhcp-source', id: 5 }} canManage />);
    await screen.findByTestId('ssh-host-key-status');
    expect(sshHostKeyApi.getForDhcpSource).toHaveBeenCalledWith(5);
    expect(sshHostKeyApi.getForSwitch).not.toHaveBeenCalled();
  });
});

describe('SshHostKeyPanel permissions', () => {
  it('hides every action for a user without ssh_host_keys:manage', async () => {
    await renderPanel(CHANGED, false);
    expect(screen.queryByRole('button', { name: /trust this key/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /forget key/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /fetch key now/i })).toBeNull();
    expect(screen.getByText(/ask an admin/i)).toBeInTheDocument();
  });
});

describe('SshHostKeyPanel actions', () => {
  it('trust repeats the fingerprint and posts the one shown', async () => {
    const user = userEvent.setup();
    await renderPanel(CHANGED);
    vi.mocked(sshHostKeyApi.trust).mockResolvedValue(
      key({ fingerprint_sha256: PRESENTED, key_type: 'ssh-rsa', trust_source: 'admin', trusted_by: 'alice' }),
    );

    await user.click(screen.getByRole('button', { name: /trust this key/i }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByTestId('trust-dialog-fingerprint')).toHaveTextContent(PRESENTED);
    expect(within(dialog).getByText(/vendor's command/)).toBeInTheDocument();
    expect(within(dialog).getByText(/ssh-keygen -lf/)).toBeInTheDocument();
    expect(sshHostKeyApi.trust).not.toHaveBeenCalled();

    await user.click(within(dialog).getByRole('button', { name: /trust this key/i }));
    await waitFor(() => expect(sshHostKeyApi.trust).toHaveBeenCalledWith(7, PRESENTED));
    await waitFor(() =>
      expect(screen.getByTestId('ssh-host-key-status')).toHaveTextContent('Trusted'),
    );
    expect(screen.getByText(/Trusted by an admin \(alice\)/)).toBeInTheDocument();
  });

  it('after trust, "Scan now" starts a scan through onScanNow', async () => {
    const user = userEvent.setup();
    const onScanNow = vi.fn().mockResolvedValue(undefined);
    const onChanged = vi.fn();
    vi.mocked(sshHostKeyApi.getForSwitch).mockResolvedValue(CHANGED);
    render(
      <SshHostKeyPanel
        target={SWITCH}
        canManage
        onScanNow={onScanNow}
        onChanged={onChanged}
      />,
    );
    await screen.findByTestId('ssh-host-key-status');
    // No scan offer before a trust.
    expect(screen.queryByRole('button', { name: /scan now/i })).toBeNull();
    vi.mocked(sshHostKeyApi.trust).mockResolvedValue(
      key({ fingerprint_sha256: PRESENTED, trust_source: 'admin', trusted_by: 'alice' }),
    );

    await user.click(screen.getByRole('button', { name: /trust this key/i }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: /trust this key/i }));
    // The parent refetches the switch, so the refused-key alert goes away.
    await waitFor(() => expect(onChanged).toHaveBeenCalled());

    const scanNow = await screen.findByRole('button', { name: /scan now/i });
    expect(onScanNow).not.toHaveBeenCalled();
    await user.click(scanNow);
    expect(onScanNow).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(screen.queryByRole('button', { name: /scan now/i })).toBeNull());
    expect(screen.getByTestId('ssh-host-key-notice')).toHaveTextContent(/scan started/i);
  });

  it('"Scan now" is disabled while a scan runs', async () => {
    const user = userEvent.setup();
    vi.mocked(sshHostKeyApi.getForSwitch).mockResolvedValue(CHANGED);
    render(
      <SshHostKeyPanel target={SWITCH} canManage onScanNow={vi.fn()} scanning />,
    );
    await screen.findByTestId('ssh-host-key-status');
    vi.mocked(sshHostKeyApi.trust).mockResolvedValue(key({ fingerprint_sha256: PRESENTED }));
    await user.click(screen.getByRole('button', { name: /trust this key/i }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: /trust this key/i }));
    expect(await screen.findByRole('button', { name: /scan now/i })).toBeDisabled();
  });

  it('without onScanNow, trust offers no scan', async () => {
    const user = userEvent.setup();
    await renderPanel(CHANGED);
    vi.mocked(sshHostKeyApi.trust).mockResolvedValue(key({ fingerprint_sha256: PRESENTED }));
    await user.click(screen.getByRole('button', { name: /trust this key/i }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: /trust this key/i }));
    await screen.findByTestId('ssh-host-key-notice');
    expect(screen.queryByRole('button', { name: /scan now/i })).toBeNull();
  });

  it('trust 409: says the pending key changed and names the new fingerprint', async () => {
    const user = userEvent.setup();
    await renderPanel(CHANGED);
    vi.mocked(sshHostKeyApi.trust).mockRejectedValue(
      new ApiError('Request failed with status 409', 409, {
        detail: {
          code: 'ssh_host_key_pending_changed',
          message: 'The pending key is not the one you confirmed.',
          pending_fingerprint: 'SHA256:newerNewer',
        },
      }),
    );
    await user.click(screen.getByRole('button', { name: /trust this key/i }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: /trust this key/i }));
    expect(
      await within(dialog).findByText(/not the one you confirmed.*SHA256:newerNewer/),
    ).toBeInTheDocument();
    // The panel reloads so the new pending key is shown.
    await waitFor(() => expect(sshHostKeyApi.getForSwitch).toHaveBeenCalledTimes(2));
  });

  it('forget asks to confirm before it deletes', async () => {
    const user = userEvent.setup();
    await renderPanel(key());
    vi.mocked(sshHostKeyApi.forget).mockResolvedValue(undefined);

    await user.click(screen.getByRole('button', { name: /forget key/i }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/forget the stored key/i)).toBeInTheDocument();
    expect(sshHostKeyApi.forget).not.toHaveBeenCalled();

    // Cancel does nothing.
    await user.click(within(dialog).getByRole('button', { name: /cancel/i }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(sshHostKeyApi.forget).not.toHaveBeenCalled();

    vi.mocked(sshHostKeyApi.getForSwitch).mockResolvedValue(NONE);
    await user.click(screen.getByRole('button', { name: /forget key/i }));
    const again = await screen.findByRole('dialog');
    await user.click(within(again).getByRole('button', { name: /forget key/i }));
    await waitFor(() => expect(sshHostKeyApi.forget).toHaveBeenCalledWith(7));
    await waitFor(() =>
      expect(screen.getByTestId('ssh-host-key-status')).toHaveTextContent('No key stored'),
    );
  });

  it('after forget, "Scan now" starts a scan through onScanNow', async () => {
    const user = userEvent.setup();
    const onScanNow = vi.fn().mockResolvedValue(undefined);
    vi.mocked(sshHostKeyApi.getForSwitch).mockResolvedValue(key());
    render(<SshHostKeyPanel target={SWITCH} canManage onScanNow={onScanNow} />);
    await screen.findByTestId('ssh-host-key-status');
    expect(screen.queryByRole('button', { name: /scan now/i })).toBeNull();
    vi.mocked(sshHostKeyApi.forget).mockResolvedValue(undefined);
    vi.mocked(sshHostKeyApi.getForSwitch).mockResolvedValue(NONE);

    await user.click(screen.getByRole('button', { name: /forget key/i }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: /forget key/i }));

    expect(await screen.findByTestId('ssh-host-key-notice')).toHaveTextContent(
      /key forgotten.*policy/i,
    );
    const scanNow = await screen.findByRole('button', { name: /scan now/i });
    expect(onScanNow).not.toHaveBeenCalled();
    await user.click(scanNow);
    expect(onScanNow).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(screen.queryByRole('button', { name: /scan now/i })).toBeNull());
    expect(screen.getByTestId('ssh-host-key-notice')).toHaveTextContent(
      /key forgotten\. a scan started/i,
    );
  });

  it('without onScanNow, forget offers no scan', async () => {
    const user = userEvent.setup();
    await renderPanel(key());
    vi.mocked(sshHostKeyApi.forget).mockResolvedValue(undefined);
    vi.mocked(sshHostKeyApi.getForSwitch).mockResolvedValue(NONE);
    await user.click(screen.getByRole('button', { name: /forget key/i }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: /forget key/i }));
    expect(await screen.findByTestId('ssh-host-key-notice')).toHaveTextContent(
      /^Key forgotten\.$/,
    );
    expect(screen.queryByRole('button', { name: /scan now/i })).toBeNull();
  });

  it('fetch reports a pending key and shows it', async () => {
    const user = userEvent.setup();
    await renderPanel(key());
    vi.mocked(sshHostKeyApi.probeSwitch).mockResolvedValue({
      result: 'pending',
      key_type: 'ssh-rsa',
      fingerprint_sha256: PRESENTED,
      host_key: CHANGED,
    });
    await user.click(screen.getByRole('button', { name: /fetch key now/i }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/does not log in/i)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: /fetch key now/i }));
    await waitFor(() => expect(sshHostKeyApi.probeSwitch).toHaveBeenCalledWith(42));
    expect(await screen.findByText(/presented a key that is not trusted: SHA256:presented/)).toBeInTheDocument();
    expect(screen.getByTestId('ssh-host-key-presented-fp')).toHaveTextContent(PRESENTED);
  });

  it.each([
    [504, '10.0.0.1:22 did not answer in time.', /did not answer in time/],
    [502, '10.0.0.1:22 refused the connection.', /could not read the key.*refused the connection/i],
    [403, 'Missing permission: ssh_host_keys:manage', /ssh_host_keys:manage permission/],
  ])('fetch error %i has a clear message', async (status, detail, expected) => {
    const user = userEvent.setup();
    await renderPanel(key());
    vi.mocked(sshHostKeyApi.probeSwitch).mockRejectedValue(
      new ApiError(detail, status, { detail }),
    );
    await user.click(screen.getByRole('button', { name: /fetch key now/i }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: /fetch key now/i }));
    expect(await within(dialog).findByText(expected)).toBeInTheDocument();
  });

  it('load error 422 shows the API detail', async () => {
    vi.mocked(sshHostKeyApi.getForSwitch).mockRejectedValue(
      new ApiError('x', 422, { detail: 'The switch has no IP address or host name.' }),
    );
    render(<SshHostKeyPanel target={SWITCH} canManage />);
    expect(await screen.findByTestId('ssh-host-key-load-error')).toHaveTextContent(
      'The switch has no IP address or host name.',
    );
  });
});
