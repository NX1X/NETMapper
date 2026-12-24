// Admin > SSH host keys: lists stored keys, filters by status, forget asks first.

import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../services/api', () => ({
  sshHostKeyApi: {
    list: vi.fn(),
    forget: vi.fn(),
  },
}));

import { SshHostKeysAdmin } from './SshHostKeysAdmin';
import { sshHostKeyApi } from '../services/api';
import type { SshHostKey } from '../types';

const ROW: SshHostKey = {
  id: 4,
  host: '10.0.0.1',
  port: 22,
  status: 'changed',
  key_type: 'ssh-ed25519',
  fingerprint_sha256: 'SHA256:old',
  public_key_openssh: null,
  trust_source: 'first_use',
  trusted_at: null,
  trusted_by: 'system',
  first_seen_at: null,
  last_seen_at: null,
  pending: {
    key_type: 'ssh-rsa',
    fingerprint_sha256: 'SHA256:new',
    reason: 'changed',
    first_seen_at: null,
    last_seen_at: null,
    seen_count: 2,
    public_key_openssh: 'ssh-rsa AAAA',
  },
};

afterEach(() => {
  vi.clearAllMocks();
});

describe('SshHostKeysAdmin', () => {
  it('lists keys and filters by status', async () => {
    vi.mocked(sshHostKeyApi.list).mockResolvedValue([ROW]);
    const user = userEvent.setup();
    render(<SshHostKeysAdmin />);
    expect(await screen.findByText('SHA256:new')).toBeInTheDocument();
    expect(screen.getByText('SHA256:old')).toBeInTheDocument();
    expect(sshHostKeyApi.list).toHaveBeenCalledWith({ status: undefined, host: undefined });

    await user.click(screen.getByRole('combobox', { name: /status/i }));
    await user.click(await screen.findByRole('option', { name: 'Key changed' }));
    await waitFor(() =>
      expect(sshHostKeyApi.list).toHaveBeenLastCalledWith({ status: 'changed', host: undefined }),
    );
  });

  it('forget asks to confirm, then deletes and reloads', async () => {
    vi.mocked(sshHostKeyApi.list).mockResolvedValue([ROW]);
    vi.mocked(sshHostKeyApi.forget).mockResolvedValue(undefined);
    const user = userEvent.setup();
    render(<SshHostKeysAdmin />);
    await user.click(await screen.findByRole('button', { name: 'Forget key of 10.0.0.1:22' }));
    const dialog = await screen.findByRole('dialog');
    expect(sshHostKeyApi.forget).not.toHaveBeenCalled();
    await user.click(within(dialog).getByRole('button', { name: /forget key/i }));
    await waitFor(() => expect(sshHostKeyApi.forget).toHaveBeenCalledWith(4));
    await waitFor(() => expect(sshHostKeyApi.list).toHaveBeenCalledTimes(2));
  });
});
