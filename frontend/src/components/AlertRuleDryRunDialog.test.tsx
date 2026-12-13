// Tests for AlertRuleDryRunDialog.
//
// Coverage:
//   1. Renders loading state while the API call is pending.
//   2. Renders all channels with would_fire + suppressed_by mapped to human labels.
//   3. Shows the correct "X of Y channels would fire" headline.
//   4. Closes when the Close button is clicked.

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi, afterEach, beforeEach } from 'vitest';
import type { AlertRuleDryRunResponse } from '../types';

// ---------------------------------------------------------------------------
// Mock the API module
// ---------------------------------------------------------------------------
// vi.hoisted() ensures mockRun is initialised before vi.mock() hoisting.
const { mockRun } = vi.hoisted(() => ({ mockRun: vi.fn() }));

vi.mock('../services/api', () => ({
  alertRuleDryRunApi: {
    run: mockRun,
  },
}));

import { AlertRuleDryRunDialog } from './AlertRuleDryRunDialog';

afterEach(() => {
  vi.clearAllMocks();
});

// ---------------------------------------------------------------------------
// Helper fixtures
// ---------------------------------------------------------------------------
const SAMPLE_RESULT: AlertRuleDryRunResponse = {
  rule_id: 42,
  rule_active: true,
  would_fire_count: 1,
  suppressed_count: 1,
  channels: [
    {
      channel_id: 1,
      channel_name: 'Slack alerts',
      channel_type: 'slack',
      would_fire: true,
      suppressed_by: [],
    },
    {
      channel_id: 2,
      channel_name: 'Email ops',
      channel_type: 'email',
      would_fire: false,
      suppressed_by: ['quiet_hours', 'throttled'],
    },
  ],
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
describe('<AlertRuleDryRunDialog />', () => {
  beforeEach(() => {
    // Default: hanging promise so we can test the loading state.
    mockRun.mockReturnValue(new Promise(() => {}));
  });

  it('renders the loading state while the API is pending', () => {
    render(
      <AlertRuleDryRunDialog
        open={true}
        ruleId={42}
        ruleName="Device offline"
        onClose={vi.fn()}
      />
    );

    // The loading spinner should be visible.
    expect(screen.getByTestId('dry-run-loading')).toBeInTheDocument();
  });

  it('renders all channels with would_fire and suppressed_by human labels', async () => {
    mockRun.mockResolvedValue(SAMPLE_RESULT);

    render(
      <AlertRuleDryRunDialog
        open={true}
        ruleId={42}
        ruleName="Device offline"
        onClose={vi.fn()}
      />
    );

    // Wait for the result to render.
    await waitFor(() =>
      expect(screen.queryByTestId('dry-run-loading')).not.toBeInTheDocument()
    );

    // Channel 1: Slack - should fire (green check).
    expect(screen.getByText('Slack alerts')).toBeInTheDocument();
    expect(screen.getByTestId('fire-yes-1')).toBeInTheDocument();

    // Channel 2: Email - suppressed.
    expect(screen.getByText('Email ops')).toBeInTheDocument();
    expect(screen.getByTestId('fire-no-2')).toBeInTheDocument();

    // Human-readable suppression labels.
    expect(screen.getByText('Inside quiet hours')).toBeInTheDocument();
    expect(screen.getByText('Throttle limit reached')).toBeInTheDocument();
  });

  it('shows the correct count headline', async () => {
    mockRun.mockResolvedValue(SAMPLE_RESULT);

    render(
      <AlertRuleDryRunDialog
        open={true}
        ruleId={42}
        ruleName="Device offline"
        onClose={vi.fn()}
      />
    );

    await waitFor(() =>
      expect(screen.queryByTestId('dry-run-loading')).not.toBeInTheDocument()
    );

    // "1 of 2 channels would fire"
    expect(screen.getByTestId('dry-run-headline')).toHaveTextContent(
      '1 of 2 channels would fire'
    );
  });

  it('calls onClose when the Close button is clicked', async () => {
    mockRun.mockResolvedValue(SAMPLE_RESULT);
    const onClose = vi.fn();

    render(
      <AlertRuleDryRunDialog
        open={true}
        ruleId={42}
        ruleName="Device offline"
        onClose={onClose}
      />
    );

    await waitFor(() =>
      expect(screen.queryByTestId('dry-run-loading')).not.toBeInTheDocument()
    );

    const user = userEvent.setup();
    await user.click(screen.getByTestId('dry-run-close'));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('shows missing channel name when channel_name is null', async () => {
    const resultWithMissingChannel: AlertRuleDryRunResponse = {
      ...SAMPLE_RESULT,
      channels: [
        {
          channel_id: 99,
          channel_name: null,
          channel_type: null,
          would_fire: false,
          suppressed_by: ['channel_missing'],
        },
      ],
      would_fire_count: 0,
      suppressed_count: 1,
    };
    mockRun.mockResolvedValue(resultWithMissingChannel);

    render(
      <AlertRuleDryRunDialog
        open={true}
        ruleId={42}
        ruleName="Test"
        onClose={vi.fn()}
      />
    );

    await waitFor(() =>
      expect(screen.queryByTestId('dry-run-loading')).not.toBeInTheDocument()
    );

    expect(screen.getByText('Missing channel #99')).toBeInTheDocument();
    expect(screen.getByText('Channel not found')).toBeInTheDocument();
  });

  it('shows an error when the API call fails', async () => {
    mockRun.mockRejectedValue(new Error('Network error'));

    render(
      <AlertRuleDryRunDialog
        open={true}
        ruleId={42}
        ruleName="Test"
        onClose={vi.fn()}
      />
    );

    await waitFor(() =>
      expect(screen.queryByTestId('dry-run-loading')).not.toBeInTheDocument()
    );

    expect(screen.getByText('Network error')).toBeInTheDocument();
  });
});
