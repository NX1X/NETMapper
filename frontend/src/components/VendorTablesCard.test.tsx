// Tests for the vendor lookup tables card (Settings > Advanced).
//
// The card must show the source, date and size of each IEEE table, upload a
// picked file, show a rejected upload's reason, remove an upload, and report
// which tables a refresh could not update. It hides "Refresh from IEEE" when
// the backend cannot download.

import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { VendorTablesCard } from './VendorTablesCard';
import type { OuiTableStatus } from '../types';

vi.mock('../services/api', () => ({
  systemApi: {
    getOUIStats: vi.fn(),
    uploadOuiTable: vi.fn(),
    removeOuiUpload: vi.fn(),
    refreshOuiTables: vi.fn(),
  },
}));

const { systemApi } = await import('../services/api');

function row(over: Partial<OuiTableStatus>): OuiTableStatus {
  return {
    registry: 'MA-L',
    prefix_bits: 24,
    source: 'bundled',
    entries: 40787,
    updated_at: '2026-12-26',
    file_name: null,
    has_upload: false,
    downloaded_at: null,
    bundled_date: '2026-12-26',
    ieee_url: 'https://standards-oui.ieee.org/oui/oui.txt',
    ...over,
  };
}

const TABLES: OuiTableStatus[] = [
  row({ registry: 'MA-S', prefix_bits: 36, entries: 7371 }),
  row({ registry: 'MA-M', prefix_bits: 28, source: 'downloaded', entries: 6761, updated_at: '2026-12-20T04:30:00+00:00' }),
  row({ registry: 'MA-L' }),
];

function stats(refresh = true, tables = TABLES) {
  return {
    oui_database: { total_vendors: 0, cache_loaded: true, refresh_available: refresh, tables },
    description: '',
  };
}

beforeEach(() => {
  vi.mocked(systemApi.getOUIStats).mockResolvedValue(stats());
});

afterEach(() => {
  vi.clearAllMocks();
});

describe('VendorTablesCard', () => {
  it('shows source, date and entries of each table and the snapshot date', async () => {
    render(<VendorTablesCard />);
    const ms = await screen.findByTestId('oui-row-MA-S');
    expect(within(ms).getByText('MA-S (36-bit)')).toBeTruthy();
    expect(within(ms).getByText('Bundled snapshot')).toBeTruthy();
    expect(within(ms).getByText('2026-12-26')).toBeTruthy();
    expect(within(ms).getByText((7371).toLocaleString())).toBeTruthy();
    const mm = screen.getByTestId('oui-row-MA-M');
    expect(within(mm).getByText('IEEE download')).toBeTruthy();
    expect(screen.getByText(/IEEE data of 2026-12-26/)).toBeTruthy();
    expect(screen.getByRole('button', { name: /Refresh from IEEE/ })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /Remove uploaded/ })).toBeNull();
  });

  it('hides the refresh button when the backend cannot download', async () => {
    vi.mocked(systemApi.getOUIStats).mockResolvedValue(stats(false));
    render(<VendorTablesCard />);
    await screen.findByTestId('oui-row-MA-L');
    expect(screen.queryByRole('button', { name: /Refresh from IEEE/ })).toBeNull();
  });

  it('uploads a picked file and shows the new source', async () => {
    const after = TABLES.map((t) =>
      t.registry === 'MA-M'
        ? { ...t, source: 'uploaded' as const, file_name: 'mam.txt', has_upload: true }
        : t
    );
    vi.mocked(systemApi.uploadOuiTable).mockResolvedValue({
      registry: 'MA-M',
      entries: 6761,
      tables: after,
    });
    const user = userEvent.setup();
    render(<VendorTablesCard />);
    await screen.findByTestId('oui-row-MA-M');
    const file = new File(['x'], 'mam.txt', { type: 'text/plain' });
    await user.upload(screen.getByTestId('oui-file-input'), file);
    await waitFor(() => expect(systemApi.uploadOuiTable).toHaveBeenCalledWith(file));
    expect(await screen.findByText(/Uploaded MA-M table/)).toBeTruthy();
    const mm = screen.getByTestId('oui-row-MA-M');
    expect(within(mm).getByText('Uploaded')).toBeTruthy();
    expect(within(mm).getByText('mam.txt')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Remove uploaded MA-M table' })).toBeTruthy();
  });

  it('shows why an upload was rejected', async () => {
    vi.mocked(systemApi.uploadOuiTable).mockRejectedValue(
      new Error('the file has malformed records: line 4: assignment is not 7 hex digits')
    );
    const user = userEvent.setup();
    render(<VendorTablesCard />);
    await screen.findByTestId('oui-row-MA-M');
    await user.upload(
      screen.getByTestId('oui-file-input'),
      new File(['x'], 'mam.csv', { type: 'text/csv' })
    );
    expect(await screen.findByText(/line 4: assignment is not 7 hex digits/)).toBeTruthy();
  });

  it('removes an upload', async () => {
    vi.mocked(systemApi.getOUIStats).mockResolvedValue(
      stats(true, TABLES.map((t) => (t.registry === 'MA-L' ? { ...t, source: 'uploaded' as const, has_upload: true } : t)))
    );
    vi.mocked(systemApi.removeOuiUpload).mockResolvedValue({ tables: TABLES });
    const user = userEvent.setup();
    render(<VendorTablesCard />);
    await user.click(await screen.findByRole('button', { name: 'Remove uploaded MA-L table' }));
    expect(systemApi.removeOuiUpload).toHaveBeenCalledWith('MA-L');
    expect(await screen.findByText(/Removed the uploaded MA-L table/)).toBeTruthy();
    expect(within(screen.getByTestId('oui-row-MA-L')).getByText('Bundled snapshot')).toBeTruthy();
  });

  it('reports the tables a refresh could not update', async () => {
    vi.mocked(systemApi.refreshOuiTables).mockResolvedValue({
      results: [
        { registry: 'MA-L', ok: true, message: '40787 entries' },
        { registry: 'MA-M', ok: false, message: 'download failed: ConnectionError' },
        { registry: 'MA-S', ok: true, message: '7371 entries' },
      ],
      tables: TABLES,
    });
    const user = userEvent.setup();
    render(<VendorTablesCard />);
    await user.click(await screen.findByRole('button', { name: /Refresh from IEEE/ }));
    expect(
      await screen.findByText(/Not updated: MA-M \(download failed: ConnectionError\)/)
    ).toBeTruthy();
  });

  it('shows a load error', async () => {
    vi.mocked(systemApi.getOUIStats).mockRejectedValue(new Error('boom'));
    render(<VendorTablesCard />);
    expect(await screen.findByText('boom')).toBeTruthy();
  });
});
