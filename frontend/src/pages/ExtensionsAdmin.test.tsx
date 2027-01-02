// ExtensionsAdmin tests: the list, the empty state, the confirm dialog, Core's
// refusal reason, the refresh of the extension UI and the detail drawer.

import { render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../components/ToastProvider';
import { fastUser } from '../test/fastMui';
import type { ExtensionInfo } from '../types';

vi.mock('../services/api', () => ({
  extensionApi: {
    listExtensions: vi.fn(),
    enableExtension: vi.fn(),
    disableExtension: vi.fn(),
  },
  adminApi: { getAuditLog: vi.fn() },
}));

vi.mock('../extensions', () => ({ refreshExtensions: vi.fn() }));

import { refreshExtensions } from '../extensions';
import { adminApi, extensionApi } from '../services/api';
import { ExtensionsAdmin } from './ExtensionsAdmin';

const list = vi.mocked(extensionApi.listExtensions);
const disable = vi.mocked(extensionApi.disableExtension);
const enable = vi.mocked(extensionApi.enableExtension);
const audit = vi.mocked(adminApi.getAuditLog);

const extension = (over: Partial<ExtensionInfo> = {}): ExtensionInfo => ({
  id: 'demo-export',
  name: 'Demo export',
  summary: 'Adds an export format.',
  version: '1.2.0',
  interface: '2',
  installed: true,
  enabled: true,
  killed: false,
  loaded: true,
  requires: [],
  critical: false,
  data: { reads: 'The audit log.', sends: 'Nothing.' },
  provides: {
    route_prefixes: ['/ext/demo-export'],
    permissions: ['demo:read'],
    token_scopes: [],
    channel_kinds: ['demo'],
    audit_formats: ['demo-csv'],
    secrets_providers: [],
    scheduler_coordinator: false,
    jobs: ['nightly'],
    ui: false,
  },
  first_seen_at: '2026-01-01T00:00:00Z',
  last_seen_at: '2026-01-02T00:00:00Z',
  changed_at: null,
  restart_needed: false,
  ...over,
});

const row = (id: number, action: string, occurred_at: string) => ({
  id,
  actor_username: 'root',
  actor_id: 1,
  action,
  target_type: 'extension',
  target_id: 'demo-export',
  context: null,
  occurred_at,
  request_ip: null,
});

const renderPage = () =>
  render(
    <ToastProvider>
      <ExtensionsAdmin />
    </ToastProvider>
  );

const theSwitch = () => screen.findByRole('switch', { name: 'Demo export on' });

beforeEach(() => {
  list.mockResolvedValue({ extensions: [extension()] });
});

afterEach(() => {
  vi.resetAllMocks();
});

describe('<ExtensionsAdmin />', () => {
  it('lists an extension with its state, what it adds and its data text', async () => {
    renderPage();
    const table = await screen.findByRole('table', { name: 'extensions' });
    expect(within(table).getByText('Demo export')).toBeInTheDocument();
    expect(within(table).getByText('1.2.0')).toBeInTheDocument();
    expect(within(table).getByText('Loaded')).toBeInTheDocument();
    expect(within(table).getByText('Channel kinds: demo')).toBeInTheDocument();
    expect(within(table).getByText('Export formats: demo-csv')).toBeInTheDocument();
    expect(within(table).getByText('Jobs: nightly')).toBeInTheDocument();
    expect(within(table).getByText('Reads: The audit log.')).toBeInTheDocument();
    expect(within(table).queryByText('Restart needed')).not.toBeInTheDocument();
    expect(await theSwitch()).toBeChecked();
  });

  it('shows the restart, killed and not installed chips', async () => {
    list.mockResolvedValue({
      extensions: [
        extension({ loaded: false, killed: true, restart_needed: true }),
        extension({
          id: 'gone',
          name: 'gone',
          installed: false,
          enabled: false,
          loaded: false,
          data: null,
          provides: null,
        }),
      ],
    });
    renderPage();
    expect(await screen.findByText('Restart needed')).toBeInTheDocument();
    expect(screen.getByText('Killed')).toBeInTheDocument();
    expect(screen.getByText('Not installed')).toBeInTheDocument();
    expect(screen.getByRole('switch', { name: 'gone on' })).toBeDisabled();
  });

  it('shows the empty state with a docs link', async () => {
    list.mockResolvedValue({ extensions: [] });
    renderPage();
    expect(await screen.findByText('No extensions are installed.')).toBeInTheDocument();
    expect(
      screen.getByText('Extensions add features to NETMapper. See the docs.')
    ).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Open the docs' })).toHaveAttribute(
      'href',
      '#/docs?path=extensions%2Finterface.md'
    );
  });

  it('asks before it turns one off, then posts and refreshes', async () => {
    const ue = fastUser();
    disable.mockResolvedValue(extension({ enabled: false }));
    renderPage();
    await ue.click(await theSwitch());

    const dialog = screen.getByRole('dialog', { name: /turn off demo export/i });
    expect(dialog).toHaveTextContent('Its data stays in the database.');
    expect(disable).not.toHaveBeenCalled();

    await ue.click(within(dialog).getByRole('button', { name: 'Turn off' }));
    await waitFor(() => expect(disable).toHaveBeenCalledWith('demo-export'));
    await waitFor(() => expect(refreshExtensions).toHaveBeenCalled());
    await waitFor(() => expect(list).toHaveBeenCalledTimes(2));
  });

  it('posts nothing after Cancel', async () => {
    const ue = fastUser();
    list.mockResolvedValue({ extensions: [extension({ enabled: false, loaded: false })] });
    renderPage();
    await ue.click(await theSwitch());
    const dialog = screen.getByRole('dialog', { name: /turn on demo export/i });
    expect(dialog).toHaveTextContent('takes effect at the next restart');
    await ue.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(enable).not.toHaveBeenCalled();
  });

  it("shows Core's reason when it refuses", async () => {
    const ue = fastUser();
    disable.mockRejectedValue(new Error('demo-report requires demo-export.'));
    renderPage();
    await ue.click(await theSwitch());
    await ue.click(screen.getByRole('button', { name: 'Turn off' }));
    expect(
      await screen.findByText(
        'Could not turn off Demo export: demo-report requires demo-export.'
      )
    ).toBeInTheDocument();
    expect(await theSwitch()).toBeChecked();
  });

  it('shows the manifest and the merged audit rows in the drawer', async () => {
    const ue = fastUser();
    audit.mockImplementation((query = {}) => {
      const state = row(1, 'extension.enabled', '2026-01-01T00:00:00Z');
      const rows = query.target_type
        ? [state]
        : [
            row(3, 'ext.other.run', '2026-01-03T00:00:00Z'),
            row(2, 'ext.demo-export.run', '2026-01-02T00:00:00Z'),
            state,
          ];
      return Promise.resolve({ total: rows.length, limit: 20, offset: 0, rows });
    });
    renderPage();
    await ue.click(await screen.findByRole('button', { name: 'details of Demo export' }));

    const drawer = screen.getByRole('dialog', { name: 'Demo export' });
    expect(within(drawer).getByText('Adds an export format.')).toBeInTheDocument();
    const log = await within(drawer).findByRole('table', {
      name: 'audit log of the extension',
    });
    const actions = within(log)
      .getAllByRole('row')
      .slice(1)
      .map((r) => within(r).getAllByRole('cell')[1].textContent);
    expect(actions).toEqual(['ext.demo-export.run', 'extension.enabled']);
    expect(audit).toHaveBeenCalledWith({
      target_type: 'extension',
      target_id: 'demo-export',
      limit: 20,
    });
  });
});
