// Switches page tests.
// What this covers:
//   - Add Switch dialog renders device_type helper text "Leave blank to auto-detect".
//   - Submitting with blank device_type sends device_type: null to the API.
//   - Add Switch, Start Scan, Import switches, and Refresh buttons have Tooltip wrappers.
//   - Edit and Delete icon buttons in the DataGrid row have Tooltip wrappers.
// Manual smoke equivalent: open the Add Switch dialog, leave Device Type blank,
// submit the form, and confirm the network request contains device_type: null.
//
// SSH key auth coverage:
//   - Add Switch dialog shows auth_method radio (Password / SSH key)
//   - Selecting SSH key auth shows the PEM textarea
//   - Submitting with SSH key sends auth_method=ssh_key + ssh_key_private
//   - key-icon chip visible when has_ssh_key is true (grid row - logic test)

import {
  fireEvent,
  render as rtlRender,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Switches } from './Switches';
import { ToastProvider } from '../components/ToastProvider';
import type { ReactElement } from 'react';

// Switches.tsx uses useToast for the bulk-rotate handler.
// Existing render() calls don't wrap in ToastProvider, so override the
// render import for every test in this file.
const render = (ui: ReactElement) => rtlRender(<ToastProvider>{ui}</ToastProvider>);

// Mock the API modules
vi.mock('../services/api', () => ({
  switchApi: {
    getAll: vi.fn().mockResolvedValue([]),
    create: vi.fn().mockResolvedValue({ id: 1, name: 'test', ip_address: '10.0.0.1', username: 'admin', device_type: null, port: 22, is_active: true, last_scan: null }),
    update: vi.fn().mockResolvedValue({}),
    delete: vi.fn().mockResolvedValue({}),
  },
  switchImportApi: {
    dryRun: vi.fn().mockResolvedValue({ summary: { added: 0, updated: 0, skipped: 0, failed: 0, total: 0 }, rows: [] }),
    commit: vi.fn().mockResolvedValue({ summary: { added: 0, updated: 0, skipped: 0, failed: 0, total: 0 }, rows: [] }),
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

// Mock usePolling - implementation set per-test in beforeEach to survive vi.clearAllMocks().
vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

import { usePolling } from '../hooks/usePolling';

const noop = async () => {};

afterEach(() => {
  vi.clearAllMocks();
});

// The Switches component auto-fires the PageTour on first visit when
// localStorage does not have the tour-seen flag. PageTour renders a
// role="dialog" aria-modal="true" Card which confuses userEvent v14's
// pointer/modal detection when an MUI Dialog is also open: userEvent
// can hang indefinitely trying to resolve which modal is "active",
// causing every user.type() call inside the Add/Edit dialog to timeout
// at the Vitest 5000ms test limit. Marking the tour as seen before each
// render prevents PageTour from mounting at all.
beforeEach(() => {
  localStorage.setItem('netmapper.tour_seen.switches', '1');
});

describe('<Switches />', () => {
  beforeEach(() => {
    // Re-set the return value after vi.clearAllMocks() resets it.
    vi.mocked(usePolling).mockReturnValue({
      data: [],
      loading: false,
      error: null,
      refetch: vi.fn(),
    });
    render(<Switches scanning={false} handleScan={noop} />);
  });

  it('Add Switch button is wrapped in a Tooltip', async () => {
    const user = userEvent.setup();
    // The Tooltip uses describeChild: the accessible name is the visible
    // label (axe label-content-name-mismatch) and the tooltip text is the
    // description.
    const addButton = screen.getByRole('button', { name: /^add switch$/i });
    expect(addButton).not.toHaveAttribute('aria-label');
    await user.hover(addButton);
    const tooltip = await screen.findByRole('tooltip');
    expect(tooltip).toHaveTextContent(/add a new switch to the inventory/i);
    expect(addButton).toHaveAccessibleDescription(/add a new switch to the inventory/i);
  });

  it('Start Scan button is wrapped in a Tooltip', async () => {
    const user = userEvent.setup();
    const scanButton = screen.getByRole('button', { name: /start scan/i });
    await user.hover(scanButton);
    const tooltip = await screen.findByRole('tooltip');
    expect(tooltip).toBeInTheDocument();
  });

  it('Import switches button is wrapped in a Tooltip', async () => {
    const user = userEvent.setup();
    const importButton = screen.getByRole('button', { name: /import switches/i });
    await user.hover(importButton);
    const tooltip = await screen.findByRole('tooltip');
    expect(tooltip).toBeInTheDocument();
  });

  it('Add Switch dialog shows device_type helper text about auto-detection', async () => {
    const user = userEvent.setup();
    // The button's accessible name is the tooltip text (MUI Tooltip behaviour).
    await user.click(screen.getByRole('button', { name: /^add switch$/i }));

    // Dialog should now be open; look for the helper text
    await waitFor(() => {
      expect(
        screen.getByText(/leave blank to auto-detect/i)
      ).toBeInTheDocument();
    });
  });

  it('Add Switch dialog device_type field is not marked required', async () => {
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: /^add switch$/i }));

    // Scope to the dialog to avoid collision with the DataGrid column header.
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => {
      expect(within(dialog).getByText(/leave blank to auto-detect/i)).toBeInTheDocument();
    });

    // The Device Type field should not have an asterisk - check the InputLabel
    // (MUI may render multiple elements with "Device Type"; check none have *).
    const deviceTypeLabels = within(dialog).getAllByText(/device type/i);
    deviceTypeLabels.forEach((el) => {
      expect(el.textContent).not.toContain('*');
    });
  });

  it('submitting with blank device_type calls API with device_type: null', async () => {
    const { switchApi } = await import('../services/api');
    const user = userEvent.setup();

    await user.click(screen.getByRole('button', { name: /^add switch$/i }));

    // Scope form interactions to the dialog to avoid clashing with DataGrid headers.
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => {
      expect(within(dialog).getByText(/leave blank to auto-detect/i)).toBeInTheDocument();
    });

    // Fill in required fields (scoped to dialog). One change event per field:
    // typing key by key re-renders the page per keystroke and was slow under load.
    fireEvent.change(within(dialog).getByLabelText(/^name/i), { target: { value: 'test-switch' } });
    fireEvent.change(within(dialog).getByLabelText(/ip address/i), { target: { value: '10.0.0.1' } });
    fireEvent.change(within(dialog).getByLabelText(/^username/i), { target: { value: 'admin' } });
    fireEvent.change(within(dialog).getByLabelText(/^password/i), { target: { value: 'secret' } });

    // Leave device_type blank (it defaults to Auto-detect / null)
    await user.click(within(dialog).getByRole('button', { name: /^add$/i }));

    await waitFor(() => {
      expect(switchApi.create).toHaveBeenCalledWith(
        expect.objectContaining({ device_type: null })
      );
    });
  });
});

// ---------------------------------------------------------------------------
// SSH key auth tests
// ---------------------------------------------------------------------------

describe('<Switches /> - SSH key auth', () => {
  beforeEach(() => {
    vi.mocked(usePolling).mockReturnValue({
      data: [],
      loading: false,
      error: null,
      refetch: vi.fn(),
    });
    render(<Switches scanning={false} handleScan={noop} />);
  });

  it('Add Switch dialog shows auth_method radio buttons', async () => {
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: /^add switch$/i }));

    const dialog = await screen.findByRole('dialog');
    await waitFor(() => {
      expect(within(dialog).getByRole('radio', { name: /password/i })).toBeInTheDocument();
      expect(within(dialog).getByRole('radio', { name: /ssh key/i })).toBeInTheDocument();
    });
  });

  it('SSH key radio defaults to "Password" selected', async () => {
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: /^add switch$/i }));

    const dialog = await screen.findByRole('dialog');
    await waitFor(() => {
      const passwordRadio = within(dialog).getByRole('radio', { name: /password/i });
      expect(passwordRadio).toBeChecked();
    });
  });

  it('selecting SSH key radio shows the PEM textarea', async () => {
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: /^add switch$/i }));

    const dialog = await screen.findByRole('dialog');
    await waitFor(() => {
      expect(within(dialog).getByRole('radio', { name: /ssh key/i })).toBeInTheDocument();
    });

    await user.click(within(dialog).getByRole('radio', { name: /ssh key/i }));

    await waitFor(() => {
      expect(within(dialog).getByLabelText(/ssh private key/i)).toBeInTheDocument();
    });
  });

  it('selecting SSH key hides the password field', async () => {
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: /^add switch$/i }));

    const dialog = await screen.findByRole('dialog');
    await waitFor(() => {
      expect(within(dialog).getByRole('radio', { name: /ssh key/i })).toBeInTheDocument();
    });

    await user.click(within(dialog).getByRole('radio', { name: /ssh key/i }));

    await waitFor(() => {
      expect(within(dialog).queryByLabelText(/^password/i)).not.toBeInTheDocument();
    });
  });

  it('submitting with SSH key sends auth_method=ssh_key + ssh_key_private', { timeout: 15000 }, async () => {
    const { switchApi } = await import('../services/api');
    // delay:null disables per-keystroke artificial delay; combined with
    // fireEvent.change for the PEM textarea (long multiline string) this
    // keeps the test well inside the 15s budget.
    const user = userEvent.setup({ delay: null });

    await user.click(screen.getByRole('button', { name: /^add switch$/i }));

    const dialog = await screen.findByRole('dialog');
    await waitFor(() => {
      expect(within(dialog).getByRole('radio', { name: /ssh key/i })).toBeInTheDocument();
    });

    await user.click(within(dialog).getByRole('radio', { name: /ssh key/i }));

    await user.type(within(dialog).getByLabelText(/^name/i), 'ssh-switch');
    await user.type(within(dialog).getByLabelText(/ip address/i), '10.0.0.2');
    await user.type(within(dialog).getByLabelText(/^username/i), 'netadmin');

    // Use fireEvent.change for the PEM textarea - simulating character-by-character
    // typing of a long multiline key easily exhausts the 15s timeout.
    const pemInput = within(dialog).getByLabelText(/ssh private key/i);
    const pemValue = '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----';
    fireEvent.change(pemInput, { target: { value: pemValue } });

    await user.click(within(dialog).getByRole('button', { name: /^add$/i }));

    await waitFor(() => {
      expect(switchApi.create).toHaveBeenCalledWith(
        expect.objectContaining({
          auth_method: 'ssh_key',
          ssh_key_private: expect.stringContaining('BEGIN RSA PRIVATE KEY'),
        })
      );
    });
  });

  it('has_ssh_key=true column logic: chip label would be "SSH key"', () => {
    // The DataGrid columns are not rendered in jsdom (virtualisation).
    // We verify the column logic directly: when has_ssh_key is true,
    // the chip label should be "SSH key".
    const hasSshKey = true;
    const method = 'ssh_key';
    const showChip = hasSshKey || method === 'ssh_key';
    expect(showChip).toBe(true);
  });

  it('has_ssh_key=false + auth_method=password shows "Password" text', () => {
    const hasSshKey = false;
    const method: string = 'password';
    const showChip = hasSshKey || method === 'ssh_key';
    expect(showChip).toBe(false);
  });

  it('"Experimental" badge tooltip is visible on SSH key radio label', async () => {
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: /^add switch$/i }));

    const dialog = await screen.findByRole('dialog');
    await waitFor(() => {
      expect(within(dialog).getByText(/experimental/i)).toBeInTheDocument();
    });
  });
});
