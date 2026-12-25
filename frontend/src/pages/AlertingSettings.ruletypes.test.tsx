// Alert rule types on the Alerting settings page.
//   - The Add Rule dialog offers a select of the supported types, each with
//     a label and a one-line description.
//   - A rule whose type the backend cannot fire shows "Never fires" and a
//     note above the rules; supported rules show no note.
//   - One line says when rules are checked.
//   - The template picker hides templates whose type is not supported.

import { screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

const { mockListTemplates } = vi.hoisted(() => ({ mockListTemplates: vi.fn() }));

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
    listTemplates: mockListTemplates,
    triggerTest: vi.fn(),
  },
  ApiError: class ApiError extends Error {},
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

import { AlertingSettings } from './AlertingSettings';
import { SUPPORTED_ALERT_RULE_TYPES, canonicalAlertType, isRuleSupported } from './alertRuleTypes';
import { usePolling } from '../hooks/usePolling';
import { notificationChannelApi } from '../services/api';
import { fastUser, renderFast } from '../test/fastMui';
import type { AlertRule } from '../types';

const NOW = new Date().toISOString();

const rule = (id: number, name: string, alertType: string, supported?: boolean): AlertRule => ({
  id,
  name,
  description: null,
  alert_type: alertType,
  severity: 'warning',
  throttle_per_minute: null,
  is_active: true,
  notification_channel_ids: [],
  conditions: null,
  created_at: NOW,
  updated_at: NOW,
  ...(supported === undefined ? {} : { supported }),
});

const withRules = (rules: AlertRule[]) => {
  vi.mocked(usePolling).mockImplementation(((fn: unknown) => ({
    data: fn === notificationChannelApi.getAll ? [] : rules,
    loading: false,
    error: null,
    refetch: vi.fn(),
  })) as unknown as typeof usePolling);
};

afterEach(() => {
  vi.clearAllMocks();
});

describe('alertRuleTypes helpers', () => {
  it('maps aliases to canonical types', () => {
    expect(canonicalAlertType('new_device')).toBe('device.new');
    expect(canonicalAlertType('device_offline')).toBe('device.offline');
    expect(canonicalAlertType('switch_unreachable')).toBe('switch.unreachable');
    expect(canonicalAlertType('arp.growth')).toBe('arp.growth');
    expect(canonicalAlertType('arp_table_growth')).toBe('arp.growth');
    expect(canonicalAlertType('arp.shrink')).toBeNull();
  });

  it('prefers the backend supported flag', () => {
    expect(isRuleSupported({ alert_type: 'device.new', supported: false })).toBe(false);
    expect(isRuleSupported({ alert_type: 'odd' })).toBe(false);
    expect(isRuleSupported({ alert_type: 'new_device' })).toBe(true);
  });
});

describe('<AlertingSettings /> - alert rule types', () => {
  it('offers a select of the supported types with descriptions', async () => {
    withRules([rule(1, 'Offline', 'device.offline', true)]);
    renderFast(<AlertingSettings />);
    const user = fastUser();

    await user.click(screen.getByRole('button', { name: /add a new alert rule/i }));
    const dialog = screen.getByRole('dialog');
    const select = within(dialog).getByRole('combobox', { name: /alert type/i });
    await user.click(select);

    const listbox = await screen.findByRole('listbox');
    const options = within(listbox).getAllByRole('option');
    expect(options).toHaveLength(SUPPORTED_ALERT_RULE_TYPES.length);
    expect(within(listbox).getByText('Device moved to another port')).toBeInTheDocument();
    expect(
      within(listbox).getByText('A device is seen on a different port of the same switch.')
    ).toBeInTheDocument();

    await user.click(within(listbox).getByText('Device offline'));
    await waitFor(() => {
      expect(select).toHaveTextContent('Device offline');
    });
    expect(
      within(dialog).getByText('A known device is no longer seen on any switch.')
    ).toBeInTheDocument();
  });

  it('marks a rule with an unsupported type as never firing', () => {
    withRules([
      rule(1, 'Good rule', 'device.new', true),
      rule(2, 'ARP rule', 'arp.shrink', false),
      rule(3, 'Legacy rule', 'something_old'),
    ]);
    renderFast(<AlertingSettings />);

    const note = screen.getByTestId('unsupported-rules-note');
    expect(note).toHaveTextContent('This rule never fires: type not supported');
    expect(note).toHaveTextContent('ARP rule');
    expect(note).toHaveTextContent('Legacy rule');
    expect(note).not.toHaveTextContent('Good rule');
    expect(screen.getByTestId('rule-unsupported-2')).toBeInTheDocument();
    expect(screen.getByTestId('rule-unsupported-3')).toBeInTheDocument();
    expect(screen.queryByTestId('rule-unsupported-1')).not.toBeInTheDocument();
  });

  it('shows no note when every rule is supported, and says when rules run', () => {
    withRules([rule(1, 'Good rule', 'new_device')]);
    renderFast(<AlertingSettings />);
    expect(screen.queryByTestId('unsupported-rules-note')).not.toBeInTheDocument();
    expect(screen.getByText(/rules are checked after every scan/i)).toBeInTheDocument();
    // Supported types show their label.
    expect(screen.getByText('New device')).toBeInTheDocument();
  });

  it('hides templates whose type is not supported', async () => {
    mockListTemplates.mockResolvedValue([
      { name: 'device-offline', rule_type: 'device.offline', severity: 'warning',
        condition_default: '{"minutes_offline": 30}', description: 'Offline.', supported: true },
      { name: 'arp-table-growth', rule_type: 'arp.growth', severity: 'info',
        condition_default: '{"growth_pct": 10}', description: 'ARP.', supported: true },
      { name: 'arp-table-shrink', rule_type: 'arp.shrink', severity: 'info',
        condition_default: '{}', description: 'ARP.', supported: false },
    ]);
    withRules([rule(1, 'Good rule', 'device.new', true)]);
    renderFast(<AlertingSettings />);
    const user = fastUser();

    await user.click(screen.getByRole('button', { name: /pre-fill the rule form from a template/i }));
    await waitFor(() => {
      expect(screen.getByText('device-offline')).toBeInTheDocument();
    });
    expect(screen.getByText('arp-table-growth')).toBeInTheDocument();
    expect(screen.queryByText('arp-table-shrink')).not.toBeInTheDocument();
  });
});
