// SetupStatusWidget tests: the first-run guide card on the Dashboard.
//
// The card reads FirstRunGuideProvider, so the tests render it inside the
// real provider with the API modules mocked.
//
// Coverage targets:
//   1. Hidden without a provider.
//   2. Progress text and next step from real data.
//   3. Hidden once every required step is done.
//   4. Hidden once dismissed (server-side preference).
//   5. "Start the guide" opens the dialog; "Hide" dismisses.
//   6. Viewer: ask-an-administrator notice while no switch exists.
//   7. Operator: counts only the steps an operator can do.

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import React, { useState } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { SetupStatusWidget } from './SetupStatusWidget';
import { FirstRunGuideProvider } from './FirstRunGuideProvider';
import { PermissionsProvider } from './PermissionsProvider';
import { ADMIN, OPERATOR, VIEWER } from '../test/permissions';
import type { PermissionsUser } from '../contexts/permissionsContextValue';
import type { BootstrapStatus } from '../types';

vi.mock('../services/api', () => ({
  bootstrapApi: { getStatus: vi.fn() },
  welcomeApi: { markSeen: vi.fn().mockResolvedValue(undefined) },
  sampleAlertRulesApi: { createStarters: vi.fn() },
}));

vi.mock('../services/preferencesApi', () => ({
  preferencesApi: { get: vi.fn(), put: vi.fn() },
  PREFERENCE_KINDS: {},
}));

import { bootstrapApi, welcomeApi } from '../services/api';
import { preferencesApi } from '../services/preferencesApi';

const NONE: BootstrapStatus = {
  has_switch: false,
  has_scan: false,
  has_notification_channel: false,
  has_scan_schedule: false,
};

const Harness: React.FC<{ user: PermissionsUser }> = ({ user }) => {
  const [open, setOpen] = useState(false);
  return (
    <PermissionsProvider user={user}>
      <FirstRunGuideProvider open={open} onOpenChange={setOpen} currentPage="dashboard">
        <SetupStatusWidget />
      </FirstRunGuideProvider>
    </PermissionsProvider>
  );
};

function renderCard(user: PermissionsUser = ADMIN) {
  return render(<Harness user={user} />);
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(preferencesApi.get).mockResolvedValue(null);
  vi.mocked(preferencesApi.put).mockResolvedValue({ kind: 'first_run_guide', value: {}, updated_at: '' });
});

describe('SetupStatusWidget', () => {
  it('renders nothing without a guide provider', () => {
    const { container } = render(<SetupStatusWidget />);
    expect(container).toBeEmptyDOMElement();
  });

  it('shows the progress and the next step', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue({ ...NONE, has_switch: true });
    renderCard();
    await waitFor(() =>
      expect(screen.getByTestId('first-run-guide-card')).toHaveTextContent(
        '1 of 5 steps done. Next: Run the first scan.'
      )
    );
    expect(screen.getByRole('button', { name: 'Continue the guide' })).toBeInTheDocument();
  });

  it('says "Start the guide" when nothing is done', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue(NONE);
    renderCard();
    expect(await screen.findByRole('button', { name: 'Start the guide' })).toBeInTheDocument();
  });

  it('hides once every required step is done', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue({
      ...NONE,
      has_switch: true,
      has_scan: true,
      has_scan_schedule: true,
    });
    vi.mocked(preferencesApi.get).mockResolvedValue({
      kind: 'first_run_guide',
      value: { dismissed: false, viewedResults: true },
      updated_at: '',
    });
    renderCard();
    await waitFor(() => expect(bootstrapApi.getStatus).toHaveBeenCalled());
    await waitFor(() => expect(preferencesApi.get).toHaveBeenCalled());
    expect(screen.queryByTestId('first-run-guide-card')).not.toBeInTheDocument();
  });

  it('hides when the user dismissed the guide', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue(NONE);
    vi.mocked(preferencesApi.get).mockResolvedValue({
      kind: 'first_run_guide',
      value: { dismissed: true, viewedResults: false },
      updated_at: '',
    });
    renderCard();
    await waitFor(() => expect(preferencesApi.get).toHaveBeenCalled());
    await waitFor(() => expect(bootstrapApi.getStatus).toHaveBeenCalled());
    expect(screen.queryByTestId('first-run-guide-card')).not.toBeInTheDocument();
  });

  it('opens the guide dialog', async () => {
    const user = userEvent.setup();
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue(NONE);
    renderCard();
    await user.click(await screen.findByRole('button', { name: 'Start the guide' }));
    expect(await screen.findByRole('dialog', { name: /welcome to netmapper/i })).toBeInTheDocument();
  });

  it('Hide dismisses the guide on the server and hides the card', async () => {
    const user = userEvent.setup();
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue(NONE);
    renderCard();
    await user.click(await screen.findByRole('button', { name: 'Hide the first-run guide' }));
    expect(screen.queryByTestId('first-run-guide-card')).not.toBeInTheDocument();
    expect(welcomeApi.markSeen).toHaveBeenCalledTimes(1);
    await waitFor(() =>
      expect(preferencesApi.put).toHaveBeenCalledWith('first_run_guide', {
        dismissed: true,
        viewedResults: false,
      })
    );
  });
});

describe('SetupStatusWidget - permissions', () => {
  it('shows a viewer only an ask-an-administrator notice while no switch exists', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue(NONE);
    renderCard(VIEWER);
    await waitFor(() =>
      expect(screen.getByTestId('setup-no-switch-notice')).toHaveTextContent(
        /ask an administrator to add a switch/i
      )
    );
    expect(screen.queryByTestId('first-run-guide-card')).not.toBeInTheDocument();
  });

  it('shows a viewer the card for the one step they can do once a switch exists', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue({ ...NONE, has_switch: true });
    renderCard(VIEWER);
    await waitFor(() =>
      expect(screen.getByTestId('first-run-guide-card')).toHaveTextContent('0 of 1 steps done.')
    );
    expect(screen.queryByTestId('setup-no-switch-notice')).not.toBeInTheDocument();
  });

  it('counts only the steps an operator can do', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue(NONE);
    renderCard(OPERATOR);
    await waitFor(() =>
      expect(screen.getByTestId('first-run-guide-card')).toHaveTextContent('0 of 3 steps done.')
    );
  });
});
