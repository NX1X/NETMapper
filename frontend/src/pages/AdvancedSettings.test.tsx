// Tests for the Advanced settings tab.
//
// What matters here is the contract with the backend, not the layout:
// a setting the API reports as pinned_by_env (the lock is on) must be
// read-only, a setting .env only starts must stay editable and offer "Use
// .env value" (null) once a stored value overrides it, saving must send only
// the fields that changed, and a rejected save must not look saved.

import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AdvancedSettings } from './AdvancedSettings';
import type { AdminSetting } from '../services/api';

vi.mock('../services/api', () => ({
  adminSettingsApi: {
    list: vi.fn(),
    update: vi.fn(),
  },
}));

const { adminSettingsApi } = await import('../services/api');

function setting(over: Partial<AdminSetting> = {}): AdminSetting {
  return {
    key: 'device_stale_hours',
    group: 'Inventory',
    label: 'Device considered stale after',
    help: 'Hours without being seen before a device is shown as stale.',
    type: 'int',
    value: 24,
    default: 24,
    source: 'default',
    pinned_by_env: false,
    env_var: 'NETMAPPER_DEVICE_STALE_HOURS',
    minimum: 1,
    maximum: 876000,
    choices: null,
    restart_required: false,
    ...over,
  };
}

beforeEach(() => {
  vi.mocked(adminSettingsApi.list).mockResolvedValue({ settings: [setting()] });
  vi.mocked(adminSettingsApi.update).mockImplementation(async (values) => ({
    settings: [
      setting({ value: Number(values.device_stale_hours), source: 'database' }),
    ],
  }));
});

afterEach(() => {
  vi.clearAllMocks();
});

describe('AdvancedSettings', () => {
  it('lists a setting with its label, help and env var', async () => {
    render(<AdvancedSettings />);
    expect(await screen.findByText('Device considered stale after')).toBeTruthy();
    expect(screen.getByText(/Hours without being seen/)).toBeTruthy();
    expect(screen.getByText('NETMAPPER_DEVICE_STALE_HOURS')).toBeTruthy();
  });

  it('groups settings under their group heading', async () => {
    render(<AdvancedSettings />);
    expect(await screen.findByText('Inventory')).toBeTruthy();
  });

  it('disables a setting the lock pins and says so', async () => {
    vi.mocked(adminSettingsApi.list).mockResolvedValue({
      settings: [
        setting({
          pinned_by_env: true,
          env_set: true,
          env_locked: true,
          env_value: 72,
          source: 'env',
          value: 72,
        }),
      ],
    });
    render(<AdvancedSettings />);
    const input = await screen.findByLabelText('Device considered stale after');
    expect((input as HTMLInputElement).disabled).toBe(true);
    expect(screen.getByText('set in .env')).toBeTruthy();
    expect(screen.getByTestId('env-note-device_stale_hours').textContent).toMatch(
      /Locked by NETMAPPER_SETTINGS_ENV_LOCK/,
    );
    expect(screen.getByText(/1 setting is locked by/i)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /use \.env value/i })).toBeNull();
  });

  it('keeps a setting .env starts editable and does not count it as locked', async () => {
    vi.mocked(adminSettingsApi.list).mockResolvedValue({
      settings: [setting({ env_set: true, env_value: 72, source: 'env', value: 72 })],
    });
    render(<AdvancedSettings />);
    const input = await screen.findByLabelText('Device considered stale after');
    expect((input as HTMLInputElement).disabled).toBe(false);
    expect(screen.queryByText('set in .env')).toBeNull();
    expect(screen.getByTestId('env-note-device_stale_hours').textContent).toBe(
      'Set in .env as NETMAPPER_DEVICE_STALE_HOURS. A value saved here wins.',
    );
    expect(screen.queryByText(/locked by/i)).toBeNull();
    // Nothing stored yet, so there is nothing to clear.
    expect(screen.queryByRole('button', { name: /use \.env value/i })).toBeNull();
  });

  it('says a stored value overrides .env and "Use .env value" sends null', async () => {
    const user = userEvent.setup();
    vi.mocked(adminSettingsApi.list).mockResolvedValue({
      settings: [setting({ env_set: true, env_value: 72, source: 'database', value: 48 })],
    });
    vi.mocked(adminSettingsApi.update).mockResolvedValue({
      settings: [setting({ env_set: true, env_value: 72, source: 'env', value: 72 })],
    });
    render(<AdvancedSettings />);
    const note = await screen.findByTestId('env-note-device_stale_hours');
    expect(note.textContent).toMatch(/Overrides \.env value 72\./);
    // "Use .env value" replaces the reset-to-default icon here.
    expect(screen.queryByRole('button', { name: /Reset .* to the default/i })).toBeNull();

    await user.click(screen.getByRole('button', { name: /use \.env value/i }));
    const input = screen.getByLabelText('Device considered stale after') as HTMLInputElement;
    expect(input.value).toBe('72');
    expect(screen.getByText('will use .env value')).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /save 1 change/i }));
    await waitFor(() =>
      expect(adminSettingsApi.update).toHaveBeenCalledWith({ device_stale_hours: null }),
    );
  });

  it('"Keep saved value" undoes a pending "Use .env value"', async () => {
    const user = userEvent.setup();
    vi.mocked(adminSettingsApi.list).mockResolvedValue({
      settings: [setting({ env_set: true, env_value: 72, source: 'database', value: 48 })],
    });
    render(<AdvancedSettings />);
    await user.click(await screen.findByRole('button', { name: /use \.env value/i }));
    await user.click(screen.getByRole('button', { name: /keep saved value/i }));
    const input = screen.getByLabelText('Device considered stale after') as HTMLInputElement;
    expect(input.value).toBe('48');
    expect(
      (screen.getByRole('button', { name: /^save$/i }) as HTMLButtonElement).disabled,
    ).toBe(true);
  });

  it('saves a new value over the .env value', async () => {
    const user = userEvent.setup();
    vi.mocked(adminSettingsApi.list).mockResolvedValue({
      settings: [setting({ env_set: true, env_value: 72, source: 'env', value: 72 })],
    });
    render(<AdvancedSettings />);
    const input = await screen.findByLabelText('Device considered stale after');
    await user.clear(input);
    await user.type(input, '24');
    await user.click(await screen.findByRole('button', { name: /save 1 change/i }));
    await waitFor(() =>
      expect(adminSettingsApi.update).toHaveBeenCalledWith({ device_stale_hours: '24' }),
    );
  });

  it('keeps Save disabled until something changes', async () => {
    render(<AdvancedSettings />);
    const save = await screen.findByRole('button', { name: /^save$/i });
    expect((save as HTMLButtonElement).disabled).toBe(true);
  });

  it('sends only the changed field and reports success', async () => {
    const user = userEvent.setup();
    render(<AdvancedSettings />);
    const input = await screen.findByLabelText('Device considered stale after');
    await user.clear(input);
    await user.type(input, '48');

    const save = await screen.findByRole('button', { name: /save 1 change/i });
    await user.click(save);

    await waitFor(() =>
      expect(adminSettingsApi.update).toHaveBeenCalledWith({
        device_stale_hours: '48',
      }),
    );
    expect(await screen.findByText('Saved.')).toBeTruthy();
  });

  it('says a restart is needed when the changed setting needs one', async () => {
    const user = userEvent.setup();
    const s = setting({
      key: 'scheduler_enabled',
      label: 'Register scan schedules at startup',
      type: 'bool',
      value: false,
      default: false,
      restart_required: true,
      group: 'Scanning',
      minimum: null,
      maximum: null,
    });
    vi.mocked(adminSettingsApi.list).mockResolvedValue({ settings: [s] });
    vi.mocked(adminSettingsApi.update).mockResolvedValue({
      settings: [{ ...s, value: true, source: 'database' }],
    });

    render(<AdvancedSettings />);
    const toggle = await screen.findByLabelText(
      'Register scan schedules at startup',
    );
    await user.click(toggle);
    await user.click(await screen.findByRole('button', { name: /save 1 change/i }));

    expect(await screen.findByText(/Restart the backend/i)).toBeTruthy();
  });

  it('shows the API error and leaves the draft in place when a save is rejected', async () => {
    const user = userEvent.setup();
    vi.mocked(adminSettingsApi.update).mockRejectedValue(
      new Error('device_stale_hours: must be at least 1'),
    );
    render(<AdvancedSettings />);
    const input = await screen.findByLabelText('Device considered stale after');
    await user.clear(input);
    await user.type(input, '0');
    await user.click(await screen.findByRole('button', { name: /save 1 change/i }));

    expect(
      await screen.findByText('device_stale_hours: must be at least 1'),
    ).toBeTruthy();
    // The typed value is still there, so the operator can correct it.
    expect((input as HTMLInputElement).value).toBe('0');
  });

  it('surfaces a load failure instead of rendering an empty page', async () => {
    vi.mocked(adminSettingsApi.list).mockRejectedValue(new Error('boom'));
    render(<AdvancedSettings />);
    expect(await screen.findByText('boom')).toBeTruthy();
  });

  it('offers a reset affordance only for a stored value', async () => {
    vi.mocked(adminSettingsApi.list).mockResolvedValue({
      settings: [setting({ value: 48, source: 'database' })],
    });
    render(<AdvancedSettings />);
    expect(
      await screen.findByRole('button', {
        name: /Reset Device considered stale after to the default/i,
      }),
    ).toBeTruthy();
  });

  it('offers no reset affordance for a default value', async () => {
    render(<AdvancedSettings />);
    await screen.findByLabelText('Device considered stale after');
    expect(
      screen.queryByRole('button', { name: /Reset .* to the default/i }),
    ).toBeNull();
  });

  it('reloads from the API on demand', async () => {
    const user = userEvent.setup();
    render(<AdvancedSettings />);
    await screen.findByLabelText('Device considered stale after');
    await user.click(screen.getByRole('button', { name: /reload/i }));
    await waitFor(() => expect(adminSettingsApi.list).toHaveBeenCalledTimes(2));
  });

  it('renders a boolean setting as a switch, not a text box', async () => {
    vi.mocked(adminSettingsApi.list).mockResolvedValue({
      settings: [
        setting({
          key: 'auto_scan_enabled',
          label: 'Scheduled scans may run',
          type: 'bool',
          value: true,
          default: true,
          group: 'Scanning',
          minimum: null,
          maximum: null,
        }),
      ],
    });
    render(<AdvancedSettings />);
    const row = await screen.findByTestId('setting-auto_scan_enabled');
    // MUI renders the switch as a visually hidden checkbox input, so query it
    // by its label rather than by role.
    const input = within(row).getByLabelText(
      'Scheduled scans may run',
    ) as HTMLInputElement;
    expect(input.type).toBe('checkbox');
    expect(input.checked).toBe(true);
    expect(within(row).getByText('On')).toBeTruthy();
  });

  it('renders a setting with choices as a select and saves the chosen value', async () => {
    const policy = setting({
      key: 'ssh_host_key_policy',
      label: 'SSH host key policy',
      type: 'str',
      value: 'accept-new',
      default: 'accept-new',
      group: 'Security',
      env_var: 'NETMAPPER_SSH_HOST_KEY_POLICY',
      minimum: null,
      maximum: null,
      choices: ['accept-new', 'strict'],
    });
    vi.mocked(adminSettingsApi.list).mockResolvedValue({ settings: [policy] });
    vi.mocked(adminSettingsApi.update).mockResolvedValue({
      settings: [{ ...policy, value: 'strict', source: 'database' }],
    });
    const user = userEvent.setup();
    render(<AdvancedSettings />);
    const row = await screen.findByTestId('setting-ssh_host_key_policy');
    // No free text box for a setting with choices.
    expect(within(row).queryByRole('textbox')).toBeNull();
    const select = within(row).getByRole('combobox', { name: 'SSH host key policy' });
    expect(select).toHaveTextContent('accept-new');

    await user.click(select);
    const listbox = await screen.findByRole('listbox');
    expect(within(listbox).getByText('accept-new (default)')).toBeTruthy();
    await user.click(within(listbox).getByText('strict'));

    await user.click(screen.getByRole('button', { name: /save 1 change/i }));
    await waitFor(() =>
      expect(adminSettingsApi.update).toHaveBeenCalledWith({ ssh_host_key_policy: 'strict' }),
    );
  });

  describe('default SSH profile for switches', () => {
    const sshDefault = setting({
      key: 'ssh_profile_default',
      label: 'Default SSH profile for switches',
      type: 'str',
      value: 'strict',
      default: 'strict',
      group: 'Security',
      env_var: 'NETMAPPER_SSH_PROFILE_DEFAULT',
      minimum: null,
      maximum: null,
      choices: ['strict', 'compat', 'legacy'],
    });

    async function pick(value: string) {
      const user = userEvent.setup();
      render(<AdvancedSettings />);
      const row = await screen.findByTestId('setting-ssh_profile_default');
      await user.click(
        within(row).getByRole('combobox', { name: 'Default SSH profile for switches' }),
      );
      const listbox = await screen.findByRole('listbox');
      await user.click(within(listbox).getByText(value));
      await user.click(screen.getByRole('button', { name: /save 1 change/i }));
      return user;
    }

    beforeEach(() => {
      vi.mocked(adminSettingsApi.list).mockResolvedValue({ settings: [sshDefault] });
      vi.mocked(adminSettingsApi.update).mockImplementation(async (values) => ({
        settings: [
          { ...sshDefault, value: String(values.ssh_profile_default), source: 'database' },
        ],
      }));
    });

    it('asks to confirm legacy with the risk, then saves', async () => {
      const user = await pick('legacy');
      const dialog = await screen.findByRole('dialog');
      expect(within(dialog).getByText(/switch password/i)).toBeTruthy();
      expect(adminSettingsApi.update).not.toHaveBeenCalled();
      await user.click(within(dialog).getByRole('button', { name: /save with legacy/i }));
      await waitFor(() =>
        expect(adminSettingsApi.update).toHaveBeenCalledWith({ ssh_profile_default: 'legacy' }),
      );
    });

    it('cancel keeps the value unsaved', async () => {
      const user = await pick('compat');
      const dialog = await screen.findByRole('dialog');
      expect(within(dialog).getByText(/CBC ciphers/)).toBeTruthy();
      await user.click(within(dialog).getByRole('button', { name: /cancel/i }));
      expect(adminSettingsApi.update).not.toHaveBeenCalled();
    });
  });
});
