// Devices quick filter chip tests.
//
// Tests the pure filter logic extracted from the Devices page useMemo.
// Avoids mounting the full Devices page (DataGrid + API deps).
//
// The quick-filter logic is:
//   - 'active':         last_seen within 24 h
//   - 'inactive':       last_seen older than 24 h (or never)
//   - 'untagged':       device has no tags in localStorage
//   - 'unknown-vendor': vendor_label and vendor are both empty/null/'unknown'
// Chips compose as intersection: all active filters must match.

import React, { useState, useMemo } from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { Chip, Box } from '@mui/material';

// ---- pure filter logic (mirrors Devices.tsx filteredDevices useMemo) ----

type QuickFilter = 'active' | 'inactive' | 'untagged' | 'unknown-vendor';

interface MinDevice {
  id: number;
  mac_address: string;
  vendor: string | null;
  vendor_label: string | null;
  last_seen: string;
}

function applyQuickFilters(
  devices: MinDevice[],
  quickFilters: Set<QuickFilter>,
  now: number,
  getTagsFn: (id: number) => string[],
): MinDevice[] {
  if (quickFilters.size === 0) return devices;
  const MS_24H = 24 * 60 * 60 * 1000;
  return devices.filter((device) => {
    for (const f of quickFilters) {
      if (f === 'active') {
        const lastSeen = device.last_seen ? new Date(device.last_seen).getTime() : 0;
        if (now - lastSeen > MS_24H) return false;
      }
      if (f === 'inactive') {
        const lastSeen = device.last_seen ? new Date(device.last_seen).getTime() : 0;
        if (now - lastSeen <= MS_24H) return false;
      }
      if (f === 'untagged') {
        if (getTagsFn(device.id).length > 0) return false;
      }
      if (f === 'unknown-vendor') {
        const v = (device.vendor_label || device.vendor || '').trim();
        if (v && v.toLowerCase() !== 'unknown') return false;
      }
    }
    return true;
  });
}

// ---- fixture data ----
// NOW = 2026-06-04T12:00:00Z
const NOW = new Date('2026-06-04T12:00:00Z').getTime();

// Device 1: recently active, has a tag, has known vendor
const device1: MinDevice = { id: 1, mac_address: 'aa:bb:cc:dd:ee:01', vendor: 'Cisco', vendor_label: 'Cisco', last_seen: '2026-06-04T11:30:00Z' };
// Device 2: old (3 days ago), no tags, known vendor 'HP'
const device2: MinDevice = { id: 2, mac_address: 'aa:bb:cc:dd:ee:02', vendor: 'HP', vendor_label: null, last_seen: '2026-06-01T00:00:00Z' };
// Device 3: recently active, no tags, unknown vendor (null)
const device3: MinDevice = { id: 3, mac_address: 'aa:bb:cc:dd:ee:03', vendor: null, vendor_label: null, last_seen: '2026-06-04T10:00:00Z' };

const ALL_DEVICES = [device1, device2, device3];

// tag stub: device 1 has a tag 'prod', others have none
function stubGetTags(id: number): string[] {
  return id === 1 ? ['prod'] : [];
}

// ---- minimal filter harness ----

const FilterHarness: React.FC = () => {
  const [quickFilters, setQuickFilters] = useState<Set<QuickFilter>>(new Set());
  const toggle = (f: QuickFilter) =>
    setQuickFilters((prev) => {
      const next = new Set(prev);
      if (next.has(f)) next.delete(f);
      else next.add(f);
      return next;
    });

  const filtered = useMemo(
    () => applyQuickFilters(ALL_DEVICES, quickFilters, NOW, stubGetTags),
    [quickFilters],
  );

  return (
    <Box>
      <Box data-testid="chip-row">
        <Chip label="Active" clickable onClick={() => toggle('active')} aria-pressed={quickFilters.has('active')} />
        <Chip label="Inactive" clickable onClick={() => toggle('inactive')} aria-pressed={quickFilters.has('inactive')} />
        <Chip label="Untagged" clickable onClick={() => toggle('untagged')} aria-pressed={quickFilters.has('untagged')} />
        <Chip label="Unknown vendor" clickable onClick={() => toggle('unknown-vendor')} aria-pressed={quickFilters.has('unknown-vendor')} />
        {quickFilters.size > 0 && (
          <Chip label="Clear filters" clickable onClick={() => setQuickFilters(new Set())} />
        )}
      </Box>
      <Box data-testid="results">
        {filtered.map((d) => (
          <div key={d.id} data-testid={`device-${d.id}`}>{d.mac_address}</div>
        ))}
      </Box>
    </Box>
  );
};

// Silence useId / matchMedia warnings in jsdom
vi.stubGlobal('matchMedia', vi.fn().mockReturnValue({
  matches: false, media: '', onchange: null, addListener: vi.fn(),
  removeListener: vi.fn(), addEventListener: vi.fn(), removeEventListener: vi.fn(), dispatchEvent: vi.fn(),
}));

describe('Devices quick filter chips - pure logic', () => {
  it('shows all devices when no chip is active', () => {
    render(<FilterHarness />);
    expect(screen.getByTestId('device-1')).toBeInTheDocument();
    expect(screen.getByTestId('device-2')).toBeInTheDocument();
    expect(screen.getByTestId('device-3')).toBeInTheDocument();
  });

  it('Active chip keeps only devices seen within 24h', () => {
    render(<FilterHarness />);
    fireEvent.click(screen.getByText('Active'));
    expect(screen.getByTestId('device-1')).toBeInTheDocument();
    expect(screen.queryByTestId('device-2')).not.toBeInTheDocument();
    expect(screen.getByTestId('device-3')).toBeInTheDocument();
  });

  it('clicking Active again removes the filter (shows all)', () => {
    render(<FilterHarness />);
    fireEvent.click(screen.getByText('Active'));
    expect(screen.queryByTestId('device-2')).not.toBeInTheDocument();
    fireEvent.click(screen.getByText('Active'));
    expect(screen.getByTestId('device-2')).toBeInTheDocument();
  });

  it('Inactive chip keeps only devices not seen within 24h', () => {
    render(<FilterHarness />);
    fireEvent.click(screen.getByText('Inactive'));
    expect(screen.queryByTestId('device-1')).not.toBeInTheDocument();
    expect(screen.getByTestId('device-2')).toBeInTheDocument();
    expect(screen.queryByTestId('device-3')).not.toBeInTheDocument();
  });

  it('Untagged chip hides devices that have tags', () => {
    render(<FilterHarness />);
    fireEvent.click(screen.getByText('Untagged'));
    expect(screen.queryByTestId('device-1')).not.toBeInTheDocument();
    expect(screen.getByTestId('device-2')).toBeInTheDocument();
    expect(screen.getByTestId('device-3')).toBeInTheDocument();
  });

  it('Unknown vendor chip keeps only devices with no vendor', () => {
    render(<FilterHarness />);
    fireEvent.click(screen.getByText('Unknown vendor'));
    expect(screen.queryByTestId('device-1')).not.toBeInTheDocument();
    expect(screen.queryByTestId('device-2')).not.toBeInTheDocument();
    expect(screen.getByTestId('device-3')).toBeInTheDocument();
  });

  it('Clear filters chip appears when any chip is active and removes all filters', () => {
    render(<FilterHarness />);
    fireEvent.click(screen.getByText('Active'));
    const clearChip = screen.getByText('Clear filters');
    expect(clearChip).toBeInTheDocument();
    fireEvent.click(clearChip);
    expect(screen.queryByText('Clear filters')).not.toBeInTheDocument();
    expect(screen.getByTestId('device-2')).toBeInTheDocument();
  });

  it('multiple chips compose as intersection (Active + Untagged)', () => {
    render(<FilterHarness />);
    fireEvent.click(screen.getByText('Active'));
    fireEvent.click(screen.getByText('Untagged'));
    // device-1: active but HAS tags -> excluded
    // device-2: inactive -> excluded
    // device-3: active + untagged -> included
    expect(screen.queryByTestId('device-1')).not.toBeInTheDocument();
    expect(screen.queryByTestId('device-2')).not.toBeInTheDocument();
    expect(screen.getByTestId('device-3')).toBeInTheDocument();
  });
});
