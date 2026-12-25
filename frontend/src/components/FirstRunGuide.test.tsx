// Tests for the first-run guide dialog: progress, done/next markers, links
// to the real pages and guides, the scan and starter-rules actions, and
// dismiss / restore.

import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ThemeProvider } from '@mui/material';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { FirstRunGuide, type FirstRunGuideProps } from './FirstRunGuide';
import { buildFirstRunSteps, firstRunProgress } from './firstRunSteps';
import { WELCOME_GUIDE_LINKS } from '../data/page-help';
import { hasPermission, type BootstrapStatus } from '../types';
import { VIEWER } from '../test/permissions';
import { getTheme } from '../theme';

vi.mock('../services/api', () => ({
  sampleAlertRulesApi: { createStarters: vi.fn() },
}));

import { sampleAlertRulesApi } from '../services/api';

const SWITCH_ONLY: BootstrapStatus = {
  has_switch: true,
  has_scan: false,
  has_notification_channel: false,
  has_scan_schedule: false,
};

function renderGuide(overrides: Partial<FirstRunGuideProps> = {}, status = SWITCH_ONLY) {
  const steps = buildFirstRunSteps({ status, viewedResults: false }, () => true);
  const props: FirstRunGuideProps = {
    open: true,
    onClose: vi.fn(),
    steps,
    progress: firstRunProgress(steps),
    dismissed: false,
    onDismiss: vi.fn(),
    onRestore: vi.fn(),
    onStartScan: vi.fn(),
    ...overrides,
  };
  render(<FirstRunGuide {...props} />);
  return props;
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe('<FirstRunGuide />', () => {
  it('shows the title, the progress and the next step', () => {
    renderGuide();
    expect(screen.getByRole('dialog', { name: /welcome to netmapper/i })).toBeInTheDocument();
    expect(screen.getByText(/1 of 5 steps done\. Next: Run the first scan\./)).toBeInTheDocument();
    expect(screen.getByRole('progressbar', { name: /first-run guide progress/i })).toHaveAttribute(
      'aria-valuenow',
      '20'
    );
  });

  it('marks done and next steps', () => {
    renderGuide();
    expect(screen.getByTestId('guide-step-state-switch')).toHaveTextContent('Done');
    expect(screen.getByTestId('guide-step-state-scan')).toHaveTextContent('Next');
    expect(screen.getByTestId('guide-step-scan')).toHaveAttribute('aria-current', 'step');
    expect(screen.getByTestId('guide-step-state-alerts')).toHaveTextContent('Optional');
  });

  it('links each step to its page and its guide', () => {
    renderGuide();
    expect(screen.getByRole('link', { name: 'Go to Switches' })).toHaveAttribute('href', '#/switches');
    expect(screen.getByRole('link', { name: 'Open Devices' })).toHaveAttribute('href', '#/devices');
    expect(screen.getByRole('link', { name: 'Open Topology' })).toHaveAttribute('href', '#/topology');
    expect(screen.getByRole('link', { name: 'Open Schedules' })).toHaveAttribute('href', '#/schedules');
    expect(screen.getByRole('link', { name: 'Open Alerting Settings' })).toHaveAttribute(
      'href',
      '#/alerting-settings'
    );
    const guide = screen.getByRole('link', { name: WELCOME_GUIDE_LINKS.addSwitch.label });
    expect(guide).toHaveAttribute('href', WELCOME_GUIDE_LINKS.addSwitch.url);
    expect(guide).toHaveAttribute('target', '_blank');
    expect(guide).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('closes when a page link is followed', async () => {
    const user = userEvent.setup();
    const props = renderGuide();
    await user.click(screen.getByRole('link', { name: 'Go to Switches' }));
    expect(props.onClose).toHaveBeenCalled();
  });

  it('starts a scan from the scan step and closes', async () => {
    const user = userEvent.setup();
    const props = renderGuide();
    await user.click(screen.getByRole('button', { name: 'Start Scan' }));
    expect(props.onStartScan).toHaveBeenCalledTimes(1);
    expect(props.onClose).toHaveBeenCalled();
  });

  it('hides Start Scan when no scan can start', () => {
    renderGuide({ onStartScan: undefined });
    expect(screen.queryByRole('button', { name: 'Start Scan' })).not.toBeInTheDocument();
  });

  it('adds the starter alert rules', async () => {
    const user = userEvent.setup();
    vi.mocked(sampleAlertRulesApi.createStarters).mockResolvedValue({ created: 3, skipped: 0 });
    renderGuide();
    await user.click(screen.getByRole('button', { name: 'Add starter alert rules' }));
    await waitFor(() => expect(screen.getByText('Added 3 starter rules.')).toBeInTheDocument());
    expect(screen.getByRole('button', { name: 'Add starter alert rules' })).toBeDisabled();
  });

  it('shows an error when the starter rules fail', async () => {
    const user = userEvent.setup();
    vi.mocked(sampleAlertRulesApi.createStarters).mockRejectedValue(new Error('Forbidden'));
    renderGuide();
    await user.click(screen.getByRole('button', { name: 'Add starter alert rules' }));
    await waitFor(() => expect(screen.getByText('Forbidden')).toBeInTheDocument());
  });

  it("dismisses with Don't show again", async () => {
    const user = userEvent.setup();
    const props = renderGuide();
    await user.click(screen.getByRole('button', { name: "Don't show again" }));
    expect(props.onDismiss).toHaveBeenCalledTimes(1);
    expect(props.onClose).toHaveBeenCalled();
  });

  it('Close only closes', async () => {
    const user = userEvent.setup();
    const props = renderGuide();
    await user.click(screen.getByRole('button', { name: 'Close' }));
    expect(props.onClose).toHaveBeenCalled();
    expect(props.onDismiss).not.toHaveBeenCalled();
  });

  it('offers to show the guide on the Dashboard again once dismissed', async () => {
    const user = userEvent.setup();
    const props = renderGuide({ dismissed: true });
    expect(screen.queryByRole('button', { name: "Don't show again" })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Show on the Dashboard' }));
    expect(props.onRestore).toHaveBeenCalledTimes(1);
  });

  it('gives a viewer the browse wording without done markers', () => {
    const steps = buildFirstRunSteps(
      { status: SWITCH_ONLY, viewedResults: false },
      (key) => hasPermission(VIEWER, key)
    );
    render(
      <FirstRunGuide
        open
        onClose={vi.fn()}
        steps={steps}
        progress={firstRunProgress(steps)}
        dismissed={false}
        onDismiss={vi.fn()}
        onRestore={vi.fn()}
      />
    );
    expect(screen.getByText('Browse the switches')).toBeInTheDocument();
    expect(screen.getByText('Follow the scans')).toBeInTheDocument();
    expect(screen.queryByTestId('guide-step-state-switch')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add starter alert rules' })).not.toBeInTheDocument();
    expect(screen.getByText(/0 of 1 steps done/)).toBeInTheDocument();
  });

  it.each(['light', 'dark'] as const)('renders under the %s theme', (mode) => {
    const steps = buildFirstRunSteps({ status: SWITCH_ONLY, viewedResults: false }, () => true);
    render(
      <ThemeProvider theme={getTheme(mode)}>
        <FirstRunGuide
          open
          onClose={vi.fn()}
          steps={steps}
          progress={firstRunProgress(steps)}
          dismissed={false}
          onDismiss={vi.fn()}
          onRestore={vi.fn()}
        />
      </ThemeProvider>
    );
    const list = screen.getByRole('list');
    expect(within(list).getAllByRole('listitem')).toHaveLength(5);
  });
});
