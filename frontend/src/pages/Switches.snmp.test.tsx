// Switches page, SNMP device types in the add-switch form:
//   - SNMP v1, v2c and v3 are offered as device types;
//   - v1 and v2c show a warning that the community travels in clear text,
//     v3 and SSH types do not.

import { render as rtlRender, screen, within } from '@testing-library/react';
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
  sshHostKeyApi: { list: vi.fn(), trust: vi.fn() },
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

import { Switches } from './Switches';
import { ToastProvider } from '../components/ToastProvider';
import { usePolling } from '../hooks/usePolling';

const render = (ui: ReactElement) => rtlRender(<ToastProvider>{ui}</ToastProvider>);
const noop = async () => {};

beforeEach(() => {
  localStorage.setItem('netmapper.tour_seen.switches', '1');
  vi.mocked(usePolling).mockReturnValue({
    data: [],
    loading: false,
    error: null,
    refetch: vi.fn(),
  } as ReturnType<typeof usePolling>);
});

afterEach(() => {
  vi.clearAllMocks();
});

async function chooseDeviceType(label: RegExp) {
  await userEvent.click(screen.getByRole('button', { name: /^add switch$/i }));
  const dialog = await screen.findByRole('dialog');
  await userEvent.click(within(dialog).getByRole('combobox', { name: /device type/i }));
  await userEvent.click(await screen.findByRole('option', { name: label }));
  return dialog;
}

describe('Switches: SNMP device types', () => {
  it('warns about clear text for SNMP v1', async () => {
    render(<Switches scanning={false} handleScan={noop} />);
    const dialog = await chooseDeviceType(/^SNMP v1/);
    expect(within(dialog).getByTestId('snmp-clear-text-warning')).toHaveTextContent(
      /clear text/i,
    );
    expect(within(dialog).getByLabelText(/password \(snmp community\)/i)).toBeInTheDocument();
  });

  it('warns about clear text for SNMP v2c', async () => {
    render(<Switches scanning={false} handleScan={noop} />);
    const dialog = await chooseDeviceType(/^SNMP v2c/);
    expect(within(dialog).getByTestId('snmp-clear-text-warning')).toBeInTheDocument();
  });

  it('does not warn for SNMP v3', async () => {
    render(<Switches scanning={false} handleScan={noop} />);
    const dialog = await chooseDeviceType(/^SNMP v3/);
    expect(within(dialog).queryByTestId('snmp-clear-text-warning')).not.toBeInTheDocument();
  });
});
