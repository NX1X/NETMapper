// Tests for DeviceKindOverrideMenu component.
// Smart device categorisation UI.

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import { ToastProvider } from './ToastProvider';
import { DeviceKindOverrideMenu } from './DeviceKindOverrideMenu';
import type { Device } from '../types';

const { mockOverride } = vi.hoisted(() => ({
  mockOverride: vi.fn(),
}));

vi.mock('../services/api', () => ({
  deviceKindApi: {
    override: mockOverride,
  },
  ApiError: class ApiError extends Error {
    status: number;
    data: unknown;
    constructor(message: string, status: number, data?: unknown) {
      super(message);
      this.name = 'ApiError';
      this.status = status;
      this.data = data;
    }
  },
}));

const baseDevice: Device = {
  id: 7,
  mac_address: 'AA:BB:CC:DD:EE:07',
  ip_address: '10.0.0.7',
  vlan: '10',
  port: 'Gi1/0/1',
  vendor: 'Cisco',
  hostname: 'host7',
  device_type: null,
  os_type: null,
  os_version: null,
  model: null,
  first_seen: '2026-01-01T00:00:00Z',
  last_seen: '2026-06-01T00:00:00Z',
  is_active: true,
  device_kind: null,
};

const renderMenu = (anchorEl: HTMLElement | null, device: Device = baseDevice, onUpdated = vi.fn(), onClose = vi.fn()) =>
  render(
    <ToastProvider>
      <DeviceKindOverrideMenu
        anchorEl={anchorEl}
        device={device}
        onClose={onClose}
        onUpdated={onUpdated}
      />
    </ToastProvider>
  );

beforeEach(() => {
  vi.clearAllMocks();
});

describe('<DeviceKindOverrideMenu /> - rendering', () => {
  it('renders kind options when anchorEl is set', () => {
    const div = document.createElement('div');
    document.body.appendChild(div);
    renderMenu(div);

    expect(screen.getByRole('menuitem', { name: /^set kind to workstation$/i })).toBeInTheDocument();
    expect(screen.getByRole('menuitem', { name: /^set kind to server$/i })).toBeInTheDocument();
    expect(screen.getByRole('menuitem', { name: /clear classification/i })).toBeInTheDocument();

    document.body.removeChild(div);
  });

  it('does not render menu items when anchorEl is null', () => {
    renderMenu(null);
    expect(screen.queryByRole('menuitem', { name: /workstation/i })).not.toBeInTheDocument();
  });
});

describe('<DeviceKindOverrideMenu /> - override action', () => {
  it('clicking a kind calls deviceKindApi.override with correct args and calls onUpdated', async () => {
    const div = document.createElement('div');
    document.body.appendChild(div);

    const updatedDevice: Device = { ...baseDevice, device_kind: 'server' };
    mockOverride.mockResolvedValueOnce(updatedDevice);
    const onUpdated = vi.fn();

    const user = userEvent.setup();
    renderMenu(div, baseDevice, onUpdated);

    await user.click(screen.getByRole('menuitem', { name: /^set kind to server$/i }));

    await waitFor(() => {
      expect(mockOverride).toHaveBeenCalledWith(7, 'server');
      expect(onUpdated).toHaveBeenCalledWith(updatedDevice);
    });

    document.body.removeChild(div);
  });

  it('clicking "Clear classification" calls override with null', async () => {
    const div = document.createElement('div');
    document.body.appendChild(div);

    const clearedDevice: Device = { ...baseDevice, device_kind: null };
    mockOverride.mockResolvedValueOnce(clearedDevice);
    const onUpdated = vi.fn();

    const user = userEvent.setup();
    renderMenu(div, baseDevice, onUpdated);

    await user.click(screen.getByRole('menuitem', { name: /clear classification/i }));

    await waitFor(() => {
      expect(mockOverride).toHaveBeenCalledWith(7, null);
    });

    document.body.removeChild(div);
  });
});

describe('<DeviceKindOverrideMenu /> - error handling', () => {
  it('shows toast error when override fails', async () => {
    const { ApiError } = await import('../services/api');
    const div = document.createElement('div');
    document.body.appendChild(div);

    mockOverride.mockRejectedValueOnce(new ApiError('Server error', 500, {}));

    const user = userEvent.setup();
    renderMenu(div);

    await user.click(screen.getByRole('menuitem', { name: /^set kind to workstation$/i }));

    await waitFor(() => {
      expect(screen.getByText(/server error/i)).toBeInTheDocument();
    });

    document.body.removeChild(div);
  });
});
