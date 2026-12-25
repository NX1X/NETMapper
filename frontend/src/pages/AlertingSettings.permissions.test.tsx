// Alerting settings: viewers see only what they can run.
//   - A viewer (notifications:read and alert_rules:read only) sees the
//     channels and rules but no Add Channel, Send test, Edit, Delete,
//     Use template or Add Rule. Dry run and test fire stay: the API allows
//     them for every reader.
//   - An admin sees every action.

import { render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('@mui/x-data-grid', () => import('../test/dataGridStub'));

vi.mock('../services/api', () => ({
  notificationChannelApi: {
    getAll: vi.fn().mockResolvedValue([]),
    create: vi.fn(),
    delete: vi.fn(),
    test: vi.fn(),
    update: vi.fn(),
  },
  alertRuleApi: {
    getAll: vi.fn().mockResolvedValue([]),
    create: vi.fn(),
    delete: vi.fn(),
    listTemplates: vi.fn().mockResolvedValue([]),
    triggerTest: vi.fn(),
  },
  ApiError: class ApiError extends Error {},
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

import { AlertingSettings } from './AlertingSettings';
import { usePolling } from '../hooks/usePolling';
import { notificationChannelApi } from '../services/api';
import { ADMIN, VIEWER, asUser } from '../test/permissions';
import type { AlertRule, NotificationChannel } from '../types';

const NOW = new Date().toISOString();

const CHANNEL: NotificationChannel = {
  id: 7,
  name: 'Ops Webhook',
  type: 'webhook',
  is_active: true,
  config: {},
  quiet_hours_start: null,
  quiet_hours_end: null,
  created_at: NOW,
  updated_at: NOW,
};

const RULE: AlertRule = {
  id: 3,
  name: 'Switch down',
  description: null,
  alert_type: 'switch_unreachable',
  severity: 'critical',
  throttle_per_minute: null,
  is_active: true,
  notification_channel_ids: [7],
  conditions: null,
  created_at: NOW,
  updated_at: NOW,
};

beforeEach(() => {
  vi.mocked(usePolling).mockImplementation(((fn: unknown) => ({
    data: fn === notificationChannelApi.getAll ? [CHANNEL] : [RULE],
    loading: false,
    error: null,
    refetch: vi.fn(),
  })) as unknown as typeof usePolling);
});

afterEach(() => {
  vi.clearAllMocks();
});

describe('<AlertingSettings /> - permissions', () => {
  it('shows a viewer channels and rules without write actions', () => {
    render(<AlertingSettings />, { wrapper: asUser(VIEWER) });

    expect(screen.getAllByText('Ops Webhook').length).toBeGreaterThan(0);
    expect(screen.getByText('Switch down')).toBeInTheDocument();
    // Buttons with a plain Tooltip take the tooltip as their name, so match
    // the visible label text.
    expect(screen.queryByText('Add Channel')).not.toBeInTheDocument();
    expect(screen.queryByText('Send test')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /edit channel/i })).not.toBeInTheDocument();
    expect(screen.queryByText('Use template...')).not.toBeInTheDocument();
    expect(screen.queryByText('Add Rule')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /delete rule/i })).not.toBeInTheDocument();
    // Read-only actions stay.
    expect(screen.getByTestId('dry-run-btn-3')).toBeInTheDocument();
  });

  it('shows an admin every action', () => {
    render(<AlertingSettings />, { wrapper: asUser(ADMIN) });

    expect(screen.getByText('Add Channel')).toBeInTheDocument();
    expect(screen.getByText('Send test')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /edit channel ops webhook/i })).toBeInTheDocument();
    expect(screen.getByText('Use template...')).toBeInTheDocument();
    expect(screen.getByText('Add Rule')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /delete rule/i })).toBeInTheDocument();
  });
});

describe('<AlertingSettings /> - empty states', () => {
  beforeEach(() => {
    vi.mocked(usePolling).mockImplementation((() => ({
      data: [],
      loading: false,
      error: null,
      refetch: vi.fn(),
    })) as unknown as typeof usePolling);
  });

  it('offers an admin the first channel and the first rule', () => {
    render(<AlertingSettings />, { wrapper: asUser(ADMIN) });
    expect(screen.getByText('No notification channels')).toBeInTheDocument();
    expect(screen.getByText('No alert rules')).toBeInTheDocument();
    expect(screen.getByTestId('empty-drawing-channel')).toBeInTheDocument();
    expect(screen.getByTestId('empty-drawing-rule')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Add your first channel' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Add your first rule' })).toBeInTheDocument();
  });

  it('tells a viewer to ask an administrator, with no action', () => {
    render(<AlertingSettings />, { wrapper: asUser(VIEWER) });
    expect(screen.getByText(/ask an administrator to add a notification channel/i)).toBeInTheDocument();
    expect(screen.getByText(/ask an administrator to add an alert rule/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /add your first/i })).not.toBeInTheDocument();
  });
});
