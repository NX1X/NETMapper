// Unit tests for ScanDiff page.
//
// Covers:
//   1. Empty state shown when no scan ids are selected.
//   2. When both ids set, scanDiffApi.diff is called.
//   3. Added/Removed/Moved panels render with correct counts.
//   4. Unchanged count footer is rendered.
//   5. Error state with retry button.
//   6. Retry button re-calls the diff API.
//   7. Scope line: "All switches", switch names, ids as fallback, and the
//      out-of-scope note.
//
// Uses a global fetch mock for /scan-history and vi.mock for services/api.

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// ---------------------------------------------------------------------------
// Hoist mocks before vi.mock() so we can reference them inside factory fns.
// ---------------------------------------------------------------------------
const { mockDiff, mockSwitches } = vi.hoisted(() => ({
  mockDiff: vi.fn(),
  mockSwitches: vi.fn(),
}));

vi.mock('../services/api', () => ({
  scanDiffApi: {
    diff: mockDiff,
  },
  switchApi: {
    getAll: mockSwitches,
  },
}));

// ---------------------------------------------------------------------------
// Mock global fetch for /scan-history endpoint.
// ---------------------------------------------------------------------------
const mockFetch = vi.fn();
global.fetch = mockFetch as unknown as typeof fetch;

import { ScanDiff } from './ScanDiff';

const SCAN_HISTORY_ROWS = [
  {
    id: 1,
    scan_id: 10,
    started_at: '2025-01-01T10:00:00Z',
    completed_at: '2025-01-01T10:05:00Z',
    status: 'success',
    trigger: 'manual',
    switch_count: 3,
    device_count: 20,
    error_message: null,
  },
  {
    id: 2,
    scan_id: 11,
    started_at: '2025-01-02T10:00:00Z',
    completed_at: '2025-01-02T10:07:00Z',
    status: 'success',
    trigger: 'scheduled',
    switch_count: 3,
    device_count: 21,
    error_message: null,
  },
];

const DIFF_RESULT = {
  scan_a: { id: 10, started_at: '2025-01-01T10:00:00Z', switch_count: 3 },
  scan_b: { id: 11, started_at: '2025-01-02T10:00:00Z', switch_count: 3 },
  added: [
    {
      id: 101,
      mac_address: 'aa:bb:cc:dd:ee:01',
      ip_address: '10.0.0.1',
      switch_id: 1,
      switch_name: 'sw-core',
      port: 'Gi0/1',
    },
  ],
  removed: [
    {
      id: 102,
      mac_address: 'aa:bb:cc:dd:ee:02',
      ip_address: '10.0.0.2',
      switch_id: 1,
      switch_name: 'sw-core',
      port: 'Gi0/2',
    },
  ],
  moved: [
    {
      id: 103,
      mac_address: 'aa:bb:cc:dd:ee:03',
      old_switch_id: 1,
      old_port: 'Gi0/3',
      new_switch_id: 2,
      new_port: 'Gi0/5',
    },
  ],
  unchanged_count: 18,
};

function setupFetchMock(ok = true) {
  mockFetch.mockResolvedValue({
    ok,
    status: ok ? 200 : 500,
    json: async () => SCAN_HISTORY_ROWS,
  });
}

afterEach(() => {
  vi.clearAllMocks();
});

describe('<ScanDiff />', () => {
  beforeEach(() => {
    setupFetchMock();
    mockSwitches.mockResolvedValue([
      { id: 1, name: 'sw-core', ip_address: '10.0.0.1' },
      { id: 2, name: 'sw-access', ip_address: '10.0.0.2' },
    ]);
  });

  it('shows "All switches" for full scans and no out-of-scope note', async () => {
    mockDiff.mockResolvedValue(DIFF_RESULT);
    render(<ScanDiff initialAId={10} initialBId={11} />);
    await waitFor(() => {
      expect(screen.getByTestId('scan-scope-a').textContent).toContain('All switches');
    });
    expect(screen.getByTestId('scan-scope-b').textContent).toContain('All switches');
    expect(screen.queryByTestId('out-of-scope-note')).toBeNull();
  });

  it('shows the covered switch names and the out-of-scope count', async () => {
    mockDiff.mockResolvedValue({
      ...DIFF_RESULT,
      scan_a: { ...DIFF_RESULT.scan_a, switch_ids: [1, 7] },
      scan_b: { ...DIFF_RESULT.scan_b, switch_ids: null },
      out_of_scope_count: 4,
    });
    render(<ScanDiff initialAId={10} initialBId={11} />);
    await waitFor(() => {
      expect(screen.getByTestId('scan-scope-a').textContent).toContain('sw-core');
    });
    // An unknown id falls back to "Switch #id".
    expect(screen.getByTestId('scan-scope-a').textContent).toContain('Switch #7');
    expect(screen.getByTestId('scan-scope-b').textContent).toContain('All switches');
    expect(screen.getByTestId('out-of-scope-note').textContent).toContain(
      '4 devices on switches outside one of the scans are left out.',
    );
  });

  it('shows switch ids when the switch list fails to load', async () => {
    mockSwitches.mockRejectedValue(new Error('forbidden'));
    mockDiff.mockResolvedValue({
      ...DIFF_RESULT,
      scan_a: { ...DIFF_RESULT.scan_a, switch_ids: [2] },
      out_of_scope_count: 1,
    });
    render(<ScanDiff initialAId={10} initialBId={11} />);
    await waitFor(() => {
      expect(screen.getByTestId('scan-scope-a').textContent).toContain('Switch #2');
    });
    expect(screen.getByTestId('out-of-scope-note').textContent).toContain(
      '1 device on a switch outside one of the scans is left out.',
    );
  });

  it('shows empty state when no ids are selected', async () => {
    render(<ScanDiff />);
    await waitFor(() => {
      expect(screen.getByTestId('empty-state')).toBeTruthy();
    });
  });

  it('calls scanDiffApi.diff when both initial ids are provided', async () => {
    mockDiff.mockResolvedValue(DIFF_RESULT);
    render(<ScanDiff initialAId={10} initialBId={11} />);
    await waitFor(() => {
      expect(mockDiff).toHaveBeenCalledWith(10, 11);
    });
  });

  it('renders Added / Removed / Moved panel headers with counts', async () => {
    mockDiff.mockResolvedValue(DIFF_RESULT);
    render(<ScanDiff initialAId={10} initialBId={11} />);
    await waitFor(() => {
      expect(screen.getAllByText(/Added/i).length).toBeGreaterThan(0);
      expect(screen.getAllByText(/Removed/i).length).toBeGreaterThan(0);
      expect(screen.getAllByText(/Moved/i).length).toBeGreaterThan(0);
    });
    // Panel header counts - all three panels have 1 entry, so (1) appears 3 times.
    expect(screen.getAllByText('(1)').length).toBe(3);
  });

  it('renders the unchanged count', async () => {
    mockDiff.mockResolvedValue(DIFF_RESULT);
    render(<ScanDiff initialAId={10} initialBId={11} />);
    await waitFor(() => {
      expect(screen.getByTestId('unchanged-count')).toBeTruthy();
    });
    expect(screen.getByTestId('unchanged-count').textContent).toContain('18');
  });

  it('shows error alert when diff fails', async () => {
    mockDiff.mockRejectedValue(new Error('Network error'));
    render(<ScanDiff initialAId={10} initialBId={11} />);
    await waitFor(() => {
      expect(screen.getByText(/Network error/i)).toBeTruthy();
    });
    expect(screen.getByRole('button', { name: /Retry/i })).toBeTruthy();
  });

  it('retry button re-calls the diff API', async () => {
    mockDiff
      .mockRejectedValueOnce(new Error('fail'))
      .mockResolvedValueOnce(DIFF_RESULT);
    render(<ScanDiff initialAId={10} initialBId={11} />);
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Retry/i })).toBeTruthy();
    });
    await userEvent.click(screen.getByRole('button', { name: /Retry/i }));
    await waitFor(() => {
      expect(mockDiff).toHaveBeenCalledTimes(2);
    });
  });
});
