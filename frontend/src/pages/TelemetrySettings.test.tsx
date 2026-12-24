// TelemetrySettings.test.tsx - unit tests
//
// Tests cover:
//   1. Renders loading spinner while fetching status
//   2. Renders both toggles with their OFF default state
//   3. Toggle enables the setting via POST /me/telemetry-status
//   4. Toggle correctly updates local state to reflect new value
//   5. Admin send button is shown only to admins
//   6. Admin send button fires POST /admin/telemetry/send and shows result
//   7. Error snackbar appears when toggle update fails
//   8. "What we never send" callout is always visible
//   9. Installation-wide anonymous statistics section (admin only, opt-out,
//      env-locked renders a disabled switch)

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import type { AdminTelemetryStatus, TelemetryStatus } from '../types';

// ---- Mock the telemetryApi ----
vi.mock('../services/api', () => ({
  telemetryApi: {
    getStatus: vi.fn(),
    updateStatus: vi.fn(),
    adminSend: vi.fn(),
    adminGet: vi.fn(),
    adminSet: vi.fn(),
  },
}));

import TelemetrySettingsPage from './TelemetrySettings';
import { telemetryApi } from '../services/api';

const mockApi = telemetryApi as {
  getStatus: ReturnType<typeof vi.fn>;
  updateStatus: ReturnType<typeof vi.fn>;
  adminSend: ReturnType<typeof vi.fn>;
  adminGet: ReturnType<typeof vi.fn>;
  adminSet: ReturnType<typeof vi.fn>;
};

const DEFAULT_STATUS: TelemetryStatus = {
  anon_stats_enabled: false,
  crash_reporting_enabled: false,
};

const DEFAULT_INSTALL_STATS: AdminTelemetryStatus = {
  telemetry_enabled: true,
  source: 'default',
  env_locked: false,
  destination_configured: false,
};

beforeEach(() => {
  vi.clearAllMocks();
  mockApi.getStatus.mockResolvedValue(DEFAULT_STATUS);
  mockApi.adminGet.mockResolvedValue(DEFAULT_INSTALL_STATS);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('TelemetrySettings page', () => {
  it('renders loading spinner while fetching status', () => {
    // Return a promise that never resolves so loading stays true.
    mockApi.getStatus.mockReturnValue(new Promise(() => {}));
    render(<TelemetrySettingsPage />);
    expect(screen.getByRole('progressbar')).toBeInTheDocument();
  });

  it('renders the usage-stats toggle and no crash-report toggle', async () => {
    render(<TelemetrySettingsPage />);
    await waitFor(() => {
      expect(
        screen.getByText(/Help improve NETMapper with anonymous usage stats/i)
      ).toBeInTheDocument();
    });
    // Sentry is not active in 0.1.0, so the option is not offered.
    expect(screen.queryByText(/crash reports/i)).not.toBeInTheDocument();
    expect(screen.queryByTestId('toggle-crash_reporting_enabled')).not.toBeInTheDocument();
  });

  it('toggles anon_stats_enabled by calling updateStatus', async () => {
    const updated: TelemetryStatus = {
      anon_stats_enabled: true,
      crash_reporting_enabled: false,
    };
    mockApi.updateStatus.mockResolvedValue(updated);

    render(<TelemetrySettingsPage />);
    // Wait for load then find the toggle via data-testid.
    await waitFor(() =>
      screen.getByTestId('toggle-anon_stats_enabled')
    );

    const toggle = screen.getByTestId('toggle-anon_stats_enabled');
    fireEvent.click(toggle);

    await waitFor(() => {
      expect(mockApi.updateStatus).toHaveBeenCalledWith({ anon_stats_enabled: true });
    });
  });

  it('reflects updated value in local state after toggle', async () => {
    const updated: TelemetryStatus = {
      anon_stats_enabled: true,
      crash_reporting_enabled: false,
    };
    mockApi.updateStatus.mockResolvedValue(updated);

    render(<TelemetrySettingsPage />);
    await waitFor(() => screen.getByTestId('toggle-anon_stats_enabled'));

    const toggle = screen.getByTestId('toggle-anon_stats_enabled');
    fireEvent.click(toggle);

    await waitFor(() => {
      // After the update the label changes from "Off" to "On".
      const labels = screen.getAllByText('On');
      expect(labels.length).toBeGreaterThan(0);
    });
  });

  it('does NOT show the admin send button for non-admin users', async () => {
    render(<TelemetrySettingsPage userRole="viewer" />);
    await waitFor(() =>
      screen.getByText(/Help improve NETMapper with anonymous usage stats/i)
    );
    expect(screen.queryByTestId('admin-send-btn')).not.toBeInTheDocument();
  });

  it('shows the admin send button for admin users', async () => {
    render(<TelemetrySettingsPage userRole="admin" />);
    await waitFor(() => {
      expect(screen.getByTestId('admin-send-btn')).toBeInTheDocument();
    });
  });

  it('admin send button calls adminSend and shows success snackbar', async () => {
    mockApi.adminSend.mockResolvedValue({ sent: true });
    render(<TelemetrySettingsPage userRole="admin" />);
    await waitFor(() => screen.getByTestId('admin-send-btn'));

    fireEvent.click(screen.getByTestId('admin-send-btn'));

    await waitFor(() => {
      expect(mockApi.adminSend).toHaveBeenCalledTimes(1);
    });
    await waitFor(() => {
      expect(
        screen.getByText(/Anonymous stats payload sent successfully/i)
      ).toBeInTheDocument();
    });
  });

  it('shows error snackbar when toggle update fails', async () => {
    mockApi.updateStatus.mockRejectedValue(new Error('Update failed'));
    render(<TelemetrySettingsPage />);
    await waitFor(() => screen.getByTestId('toggle-anon_stats_enabled'));

    const toggle = screen.getByTestId('toggle-anon_stats_enabled');
    fireEvent.click(toggle);

    await waitFor(() => {
      expect(screen.getByText('Update failed')).toBeInTheDocument();
    });
  });

  it('always renders the "What we never send" callout', async () => {
    render(<TelemetrySettingsPage />);
    await waitFor(() => screen.getByTestId('never-sent-box'));
    expect(screen.getByText(/What we NEVER send/i)).toBeInTheDocument();
    expect(screen.getByText(/Switch credentials/i)).toBeInTheDocument();
  });
});

describe('Installation-wide anonymous usage statistics (admin section)', () => {
  it('shows the section with an enabled switch for admins', async () => {
    render(<TelemetrySettingsPage userRole="admin" />);
    await waitFor(() => {
      expect(screen.getByTestId('install-stats-section')).toBeInTheDocument();
    });
    expect(
      screen.getByText(/Anonymous usage statistics \(this installation\)/i)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Nothing about your network: no IPs, MACs, hostnames/i)
    ).toBeInTheDocument();
    expect(screen.getByText('install_id')).toBeInTheDocument();
    expect(screen.getByText('ai_provider_kinds')).toBeInTheDocument();

    await waitFor(() => {
      const input = screen
        .getByTestId('toggle-install-stats')
        .querySelector('input') as HTMLInputElement;
      expect(input.checked).toBe(true);
      expect(input.disabled).toBe(false);
    });
    expect(mockApi.adminGet).toHaveBeenCalledTimes(1);
    expect(screen.queryByTestId('install-stats-env-locked')).not.toBeInTheDocument();

    const link = screen.getAllByRole('link', { name: /privacy policy/i })[0];
    expect(link).toHaveAttribute(
      'href',
      'https://github.com/NX1X/NETMapper/blob/main/PRIVACY.md'
    );
  });

  it('does NOT show the section or call adminGet for non-admin users', async () => {
    render(<TelemetrySettingsPage userRole="viewer" />);
    await waitFor(() =>
      screen.getByText(/Help improve NETMapper with anonymous usage stats/i)
    );
    expect(screen.queryByTestId('install-stats-section')).not.toBeInTheDocument();
    expect(screen.queryByTestId('toggle-install-stats')).not.toBeInTheDocument();
    expect(mockApi.adminGet).not.toHaveBeenCalled();
  });

  it('toggling off calls adminSet(false) and reflects the new value', async () => {
    mockApi.adminSet.mockResolvedValue({
      telemetry_enabled: false,
      source: 'setting',
      env_locked: false,
      destination_configured: false,
    } satisfies AdminTelemetryStatus);

    render(<TelemetrySettingsPage userRole="admin" />);
    await waitFor(() => {
      const input = screen
        .getByTestId('toggle-install-stats')
        .querySelector('input') as HTMLInputElement;
      expect(input.disabled).toBe(false);
    });

    fireEvent.click(
      screen.getByTestId('toggle-install-stats').querySelector('input') as HTMLInputElement
    );

    await waitFor(() => {
      expect(mockApi.adminSet).toHaveBeenCalledWith(false);
    });
    await waitFor(() => {
      expect(
        screen.getByText(/Anonymous usage statistics disabled for this installation/i)
      ).toBeInTheDocument();
    });
  });

  it('renders a disabled switch plus explanation when env-locked', async () => {
    mockApi.adminGet.mockResolvedValue({
      telemetry_enabled: false,
      source: 'env',
      env_locked: true,
      env_set: true,
      env_value: false,
      destination_configured: false,
    } satisfies AdminTelemetryStatus);

    render(<TelemetrySettingsPage userRole="admin" />);
    await waitFor(() => {
      expect(screen.getByTestId('install-stats-env-locked')).toBeInTheDocument();
    });
    expect(screen.getByTestId('install-stats-env-locked').textContent).toMatch(
      /set by the NETMAPPER_TELEMETRY_ENABLED\s+environment variable.*locked by\s+NETMAPPER_SETTINGS_ENV_LOCK/i
    );
    expect(screen.queryByTestId('install-stats-env-note')).not.toBeInTheDocument();

    const input = screen
      .getByTestId('toggle-install-stats')
      .querySelector('input') as HTMLInputElement;
    expect(input.disabled).toBe(true);
    expect(input.checked).toBe(false);
  });

  it('keeps the switch editable when .env sets it without the lock', async () => {
    mockApi.adminGet.mockResolvedValue({
      telemetry_enabled: false,
      source: 'env',
      env_locked: false,
      env_set: true,
      env_value: false,
      destination_configured: false,
    } satisfies AdminTelemetryStatus);

    render(<TelemetrySettingsPage userRole="admin" />);
    await waitFor(() => {
      expect(screen.getByTestId('install-stats-env-note')).toBeInTheDocument();
    });
    expect(screen.getByTestId('install-stats-env-note').textContent).toBe(
      'Set in .env as NETMAPPER_TELEMETRY_ENABLED. A value saved here wins.'
    );
    expect(screen.queryByTestId('install-stats-env-locked')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /use \.env value/i })).not.toBeInTheDocument();
    const input = screen
      .getByTestId('toggle-install-stats')
      .querySelector('input') as HTMLInputElement;
    expect(input.disabled).toBe(false);
  });

  it('"Use .env value" sends null when a saved value overrides .env', async () => {
    mockApi.adminGet.mockResolvedValue({
      telemetry_enabled: true,
      source: 'setting',
      env_locked: false,
      env_set: true,
      env_value: false,
      destination_configured: false,
    } satisfies AdminTelemetryStatus);
    mockApi.adminSet.mockResolvedValue({
      telemetry_enabled: false,
      source: 'env',
      env_locked: false,
      env_set: true,
      env_value: false,
      destination_configured: false,
    } satisfies AdminTelemetryStatus);

    render(<TelemetrySettingsPage userRole="admin" />);
    await waitFor(() => {
      expect(screen.getByTestId('install-stats-env-note')).toBeInTheDocument();
    });
    expect(screen.getByTestId('install-stats-env-note').textContent).toMatch(
      /Overrides \.env value false\./
    );
    fireEvent.click(screen.getByRole('button', { name: /use \.env value/i }));
    await waitFor(() => {
      expect(mockApi.adminSet).toHaveBeenCalledWith(null);
    });
    await waitFor(() => {
      expect(
        screen.queryByRole('button', { name: /use \.env value/i })
      ).not.toBeInTheDocument();
    });
  });

  it('says nothing is sent when no destination is configured', async () => {
    render(<TelemetrySettingsPage userRole="admin" />);
    await waitFor(() => {
      expect(screen.getByTestId('telemetry-no-destination')).toBeInTheDocument();
    });
    expect(
      screen.getByText(/Nothing is sent from this installation/i)
    ).toBeInTheDocument();
  });

  it('hides the no-destination notice when a destination is configured', async () => {
    mockApi.adminGet.mockResolvedValue({
      ...DEFAULT_INSTALL_STATS,
      destination_configured: true,
    } satisfies AdminTelemetryStatus);

    render(<TelemetrySettingsPage userRole="admin" />);
    await waitFor(() => {
      expect(screen.getByTestId('toggle-install-stats')).toBeInTheDocument();
    });
    expect(screen.queryByTestId('telemetry-no-destination')).not.toBeInTheDocument();
  });
});
