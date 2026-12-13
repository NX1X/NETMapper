// Tests for the Dry run button integration in AlertingSettings.
//
// Coverage:
//   1. "Dry run" button renders in the rules grid for each rule.
//   2. Clicking "Dry run" opens the AlertRuleDryRunDialog.
//   3. Dialog closes when onClose is triggered.
//
// Note: deep dialog content (headline, channel list, suppression labels) is
// covered exhaustively in AlertRuleDryRunDialog.test.tsx; these tests verify
// the integration layer in AlertingSettings.

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AlertRule } from '../types';

// ---------------------------------------------------------------------------
// Mock API + hooks
// ---------------------------------------------------------------------------
const { mockDryRun } = vi.hoisted(() => ({
  mockDryRun: vi.fn(),
}));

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
  alertRuleDryRunApi: {
    run: mockDryRun,
  },
  ApiError: class ApiError extends Error {
    status: number;
    data: unknown;
    constructor(message: string, status: number, data: unknown) {
      super(message);
      this.name = 'ApiError';
      this.status = status;
      this.data = data;
    }
  },
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

import { usePolling } from '../hooks/usePolling';
import { AlertingSettings } from './AlertingSettings';

afterEach(() => {
  vi.clearAllMocks();
});

// ---------------------------------------------------------------------------
// Shared fixture
// ---------------------------------------------------------------------------
const SAMPLE_RULE: AlertRule = {
  id: 7,
  name: 'Switch offline',
  alert_type: 'switch_unreachable',
  severity: 'critical',
  description: null,
  is_active: true,
  notification_channel_ids: [],
  conditions: null,
  throttle_per_minute: null,
  created_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
};

// AlertingSettings calls usePolling twice: first for channels, second for rules.
// Use mockImplementation with a call counter so every render gets valid data.
const setupWithRule = () => {
  let callCount = 0;
  vi.mocked(usePolling).mockImplementation(() => {
    callCount += 1;
    if (callCount % 2 === 1) {
      // Odd calls -> channels (empty)
      return { data: [], loading: false, error: null, refetch: vi.fn() };
    }
    // Even calls -> rules (one rule)
    return { data: [SAMPLE_RULE], loading: false, error: null, refetch: vi.fn() };
  });
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
describe('AlertingSettings - Dry run integration', () => {
  it('renders a Dry run button for each rule row', () => {
    setupWithRule();
    render(<AlertingSettings />);
    // The button is rendered inside the DataGrid action cell.
    expect(screen.getByTestId(`dry-run-btn-${SAMPLE_RULE.id}`)).toBeInTheDocument();
  });

  it('opens the dry-run dialog when the button is clicked', async () => {
    // Hanging promise so the dialog shows loading state, not a result.
    mockDryRun.mockReturnValue(new Promise(() => {}));
    setupWithRule();
    const user = userEvent.setup();

    render(<AlertingSettings />);

    await user.click(screen.getByTestId(`dry-run-btn-${SAMPLE_RULE.id}`));

    // The dialog should be in the document.
    await waitFor(() =>
      expect(screen.getByTestId('dry-run-dialog')).toBeInTheDocument()
    );
  });

  it('closes the dry-run dialog when onClose fires', async () => {
    mockDryRun.mockResolvedValue({
      rule_id: 7,
      rule_active: true,
      would_fire_count: 0,
      suppressed_count: 0,
      channels: [],
    });
    setupWithRule();
    const user = userEvent.setup();

    render(<AlertingSettings />);

    await user.click(screen.getByTestId(`dry-run-btn-${SAMPLE_RULE.id}`));

    await waitFor(() =>
      expect(screen.getByTestId('dry-run-dialog')).toBeInTheDocument()
    );

    // Wait for loading to resolve.
    await waitFor(() =>
      expect(screen.queryByTestId('dry-run-loading')).not.toBeInTheDocument()
    );

    // Click the Close button.
    await user.click(screen.getByTestId('dry-run-close'));

    await waitFor(() =>
      expect(screen.queryByTestId('dry-run-dialog')).not.toBeInTheDocument()
    );
  });
});
