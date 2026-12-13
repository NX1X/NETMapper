// Unit tests for the PresenceSparkline in DeviceTimelineDrawer.
//
// Does not test the full Drawer (that uses MUI Timeline which renders
// conditionally based on data); focuses on sparkline-specific cases:
//   - renders 30 SVG bars when observations span 30 days
//   - renders the placeholder when observations is empty
//   - rendered bars match the count of days with data

import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { DeviceTimelineDrawer } from './DeviceTimelineDrawer';
import type { Device } from '../types';

// The drawer calls deviceApi.getHistory on open - mock to return empty by default
// so we control what the sparkline sees.
vi.mock('../services/api', () => ({
  deviceApi: {
    getHistory: vi.fn().mockResolvedValue([]),
  },
}));

// MUI Lab Timeline requires a ResizeObserver in jsdom.
global.ResizeObserver = class ResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const MOCK_DEVICE: Device = {
  id: 1,
  mac_address: 'AA:BB:CC:DD:EE:FF',
  ip_address: '10.0.0.1',
  vlan: '100',
  port: 'Gi0/1',
  vendor: 'Cisco',
  hostname: null,
  device_type: null,
  os_type: null,
  os_version: null,
  model: null,
  first_seen: new Date().toISOString(),
  last_seen: new Date().toISOString(),
  is_active: true,
};

function makeDateISO(daysAgo: number): string {
  const d = new Date();
  d.setDate(d.getDate() - daysAgo);
  d.setHours(10, 0, 0, 0);
  return d.toISOString();
}

describe('<DeviceTimelineDrawer /> - PresenceSparkline', () => {
  it('renders the placeholder when no observations exist', async () => {
    render(
      <DeviceTimelineDrawer
        device={MOCK_DEVICE}
        open={true}
        onClose={vi.fn()}
      />
    );
    // The sparkline only renders after the async getHistory fetch completes.
    // findByText waits for the placeholder to appear.
    const placeholder = await screen.findByText(/timeline available after the next scan/i);
    expect(placeholder).toBeInTheDocument();
  });

  it('renders the sparkline SVG when observations are provided via mocked getHistory', async () => {
    const { deviceApi } = await import('../services/api');
    // Build 30 observations across distinct days.
    const observations = Array.from({ length: 30 }, (_, i) => ({
      id: i + 1,
      device_id: 1,
      mac_address: 'AA:BB:CC:DD:EE:FF',
      switch_id: 1,
      port: 'Gi0/1',
      vlan: '100',
      ip_address: '10.0.0.1',
      event_type: 'online' as const,
      observed_at: makeDateISO(i),
      scan_id: i + 1,
    }));
    (deviceApi.getHistory as ReturnType<typeof vi.fn>).mockResolvedValueOnce(observations);

    render(
      <DeviceTimelineDrawer
        device={MOCK_DEVICE}
        open={true}
        onClose={vi.fn()}
      />
    );

    // After async fetch the sparkline SVG should appear.
    const svg = await screen.findByRole('img', { name: /device presence over last 30 days/i });
    expect(svg).toBeInTheDocument();

    // Should render exactly 30 bars (one rect per day).
    const rects = svg.querySelectorAll('rect');
    expect(rects.length).toBe(30);
  });

  it('renders exactly 30 bars regardless of how many observations are supplied', async () => {
    const { deviceApi } = await import('../services/api');
    // Only 5 observations, all on different days in the last 30.
    const observations = Array.from({ length: 5 }, (_, i) => ({
      id: i + 1,
      device_id: 1,
      mac_address: 'AA:BB:CC:DD:EE:FF',
      switch_id: 1,
      port: 'Gi0/1',
      vlan: '100',
      ip_address: '10.0.0.1',
      event_type: 'new' as const,
      observed_at: makeDateISO(i * 3), // every 3 days
      scan_id: i + 1,
    }));
    (deviceApi.getHistory as ReturnType<typeof vi.fn>).mockResolvedValueOnce(observations);

    render(
      <DeviceTimelineDrawer
        device={MOCK_DEVICE}
        open={true}
        onClose={vi.fn()}
      />
    );

    const svg = await screen.findByRole('img', { name: /device presence over last 30 days/i });
    const rects = svg.querySelectorAll('rect');
    expect(rects.length).toBe(30);
  });
});
