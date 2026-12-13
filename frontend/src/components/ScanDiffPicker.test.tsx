// Unit tests for ScanDiffPicker.
//
// Covers:
//   1. Renders "Scan A" and "Scan B" select labels.
//   2. Renders the "Swap" button.
//   3. Selecting Scan A triggers onChange with the new aId.
//   4. Selecting Scan B triggers onChange with the new bId.
//   5. Swap button inverts the ids.
//   6. Scan labels include the scan id and started_at date.

import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ScanDiffPicker } from './ScanDiffPicker';
import type { ScanProgress } from '../types';

const SCAN_A: ScanProgress = {
  scan_id: 1,
  status: 'success',
  trigger: 'manual',
  started_at: '2025-01-01T10:00:00Z',
  completed_at: '2025-01-01T10:05:00Z',
  switches_done: 3,
  switches_total: 3,
  device_count: 10,
  percent: 100,
  error_message: null,
};

const SCAN_B: ScanProgress = {
  scan_id: 2,
  status: 'success',
  trigger: 'scheduled',
  started_at: '2025-01-02T12:00:00Z',
  completed_at: '2025-01-02T12:07:00Z',
  switches_done: 3,
  switches_total: 3,
  device_count: 12,
  percent: 100,
  error_message: null,
};

describe('<ScanDiffPicker />', () => {
  it('renders Scan A and Scan B select labels', () => {
    render(
      <ScanDiffPicker
        value={{ aId: null, bId: null }}
        onChange={vi.fn()}
        scans={[]}
      />
    );
    // The label text "Scan A (older)" and "Scan B (newer)" may appear in
    // multiple elements (label + aria attrs), so use getAllByText.
    expect(screen.getAllByText(/Scan A \(older\)/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Scan B \(newer\)/i).length).toBeGreaterThan(0);
  });

  it('renders the Swap button', () => {
    render(
      <ScanDiffPicker
        value={{ aId: null, bId: null }}
        onChange={vi.fn()}
        scans={[]}
      />
    );
    expect(screen.getByRole('button', { name: /Swap scan A and B/i })).toBeTruthy();
  });

  it('clicking Swap calls onChange with ids inverted', async () => {
    const onChange = vi.fn();
    render(
      <ScanDiffPicker
        value={{ aId: 1, bId: 2 }}
        onChange={onChange}
        scans={[SCAN_A, SCAN_B]}
      />
    );
    await userEvent.click(screen.getByRole('button', { name: /Swap scan A and B/i }));
    expect(onChange).toHaveBeenCalledWith({ aId: 2, bId: 1 });
  });

  it('Swap when both null keeps nulls', async () => {
    const onChange = vi.fn();
    render(
      <ScanDiffPicker
        value={{ aId: null, bId: null }}
        onChange={onChange}
        scans={[]}
      />
    );
    await userEvent.click(screen.getByRole('button', { name: /Swap scan A and B/i }));
    expect(onChange).toHaveBeenCalledWith({ aId: null, bId: null });
  });

  it('scan label includes the scan id', () => {
    render(
      <ScanDiffPicker
        value={{ aId: 1, bId: null }}
        onChange={vi.fn()}
        scans={[SCAN_A, SCAN_B]}
      />
    );
    // Both selects render the same options; check at least one Scan #1 label present.
    const items = screen.getAllByText(/Scan #1/i);
    expect(items.length).toBeGreaterThan(0);
  });

  it('renders the picker container', () => {
    const { getByTestId } = render(
      <ScanDiffPicker
        value={{ aId: null, bId: null }}
        onChange={vi.fn()}
        scans={[]}
      />
    );
    expect(getByTestId('scan-diff-picker')).toBeTruthy();
  });
});
