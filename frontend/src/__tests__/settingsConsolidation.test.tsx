// Settings consolidation tests.
//
// Tests:
//   1. SETTINGS_HASH_MAP maps 'telemetry-settings' to 'telemetry'.
//   2. Settings renders the Telemetry tab body when initialTab='telemetry'.
//   3. Settings renders the General tab body when initialTab='general'.
//   4. Settings renders the About tab body when initialTab='about'.

import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { SETTINGS_HASH_MAP } from '../pages/settingsHash';

// Mock all sub-tab components so we get predictable sentinel text.
vi.mock('../pages/Schedules', () => ({
  Schedules: () => <div data-testid="schedules-tab">Schedules</div>,
}));
vi.mock('../pages/AlertingSettings', () => ({
  AlertingSettings: () => <div data-testid="alerting-tab">Alerting</div>,
}));
vi.mock('../pages/LogSettings', () => ({
  LogSettings: () => <div data-testid="log-tab">Logs</div>,
}));
vi.mock('../pages/Admin', () => ({
  Admin: () => <div data-testid="admin-tab">Admin</div>,
}));
vi.mock('../pages/Help', () => ({
  Help: () => <div data-testid="help-tab">Help</div>,
}));
vi.mock('../pages/DhcpSources', () => ({
  DhcpSources: () => <div data-testid="dhcp-sources-tab">DHCP Sources</div>,
}));
vi.mock('../pages/AISettings', () => ({
  AISettings: () => <div data-testid="ai-tab">AI Settings</div>,
}));
vi.mock('../pages/TelemetrySettings', () => ({
  default: () => <div data-testid="telemetry-tab">Privacy and Telemetry</div>,
}));
vi.mock('../pages/OrganizationSettings', () => ({
  default: () => <div data-testid="org-settings-tab">Organization</div>,
}));
vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => ({ profile: null, loading: false, error: null, refresh: () => {} }),
  _resetOrganizationCache: () => {},
}));

// useMediaQuery: return false (desktop) so we always get the vertical-tabs layout.
vi.mock('@mui/material/useMediaQuery', () => ({
  default: () => false,
}));

import { Settings } from '../pages/Settings';

describe('SETTINGS_HASH_MAP', () => {
  it('maps telemetry-settings to telemetry tab', () => {
    expect(SETTINGS_HASH_MAP['telemetry-settings']).toBe('telemetry');
  });

  it('maps settings to general tab', () => {
    expect(SETTINGS_HASH_MAP['settings']).toBe('general');
  });

  it('maps ai-settings to ai tab', () => {
    expect(SETTINGS_HASH_MAP['ai-settings']).toBe('ai');
  });

  it('maps alerting-settings to alerting tab', () => {
    expect(SETTINGS_HASH_MAP['alerting-settings']).toBe('alerting');
  });
});

describe('<Settings /> consolidation', () => {
  it('renders the Telemetry tab body when initialTab=telemetry', () => {
    render(<Settings initialTab="telemetry" userRole="admin" />);
    expect(screen.getByTestId('telemetry-tab')).toBeInTheDocument();
  });

  it('renders the General tab body when initialTab=general', () => {
    render(<Settings initialTab="general" userRole="admin" />);
    expect(screen.getByText(/NETMapper version/i)).toBeInTheDocument();
  });

  it('renders the About tab body when initialTab=about', () => {
    render(<Settings initialTab="about" userRole="admin" />);
    expect(screen.getByText(/About NETMapper/i)).toBeInTheDocument();
  });

  it('falls back to first visible tab if initialTab is admin-only for non-admin', () => {
    render(<Settings initialTab="admin" userRole="viewer" />);
    // Admin tab is hidden for viewer; should fall back to General.
    expect(screen.queryByTestId('admin-tab')).not.toBeInTheDocument();
  });

  it('shows the Admin tab for admin users', () => {
    render(<Settings initialTab="admin" userRole="admin" />);
    expect(screen.getByTestId('admin-tab')).toBeInTheDocument();
  });

  it('renders the Privacy tab label in the tab list', () => {
    render(<Settings initialTab="general" userRole="admin" />);
    expect(screen.getByRole('tab', { name: /privacy/i })).toBeInTheDocument();
  });

  it('renders the About tab label in the tab list', () => {
    render(<Settings initialTab="general" userRole="admin" />);
    expect(screen.getByRole('tab', { name: /about/i })).toBeInTheDocument();
  });

  it('renders the General tab label in the tab list', () => {
    render(<Settings initialTab="general" userRole="admin" />);
    expect(screen.getByRole('tab', { name: /general/i })).toBeInTheDocument();
  });
});
