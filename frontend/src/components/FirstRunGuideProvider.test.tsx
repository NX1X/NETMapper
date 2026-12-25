// FirstRunGuideProvider tests: per-user state on the server, the results
// step completing on a page visit, reloads after a scan, and the scan action.

import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import React, { useState } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { FirstRunGuideProvider } from './FirstRunGuideProvider';
import { useFirstRunGuide } from '../hooks/useFirstRunGuide';
import { ScanActionContext, type ScanAction } from '../contexts/scanActionContextValue';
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

import { bootstrapApi } from '../services/api';
import { preferencesApi } from '../services/preferencesApi';

const SCANNED: BootstrapStatus = {
  has_switch: true,
  has_scan: true,
  has_notification_channel: false,
  has_scan_schedule: false,
};

/** Shows the guide progress so tests can read it. */
const Probe: React.FC = () => {
  const guide = useFirstRunGuide();
  if (!guide) return null;
  return (
    <>
      <span data-testid="progress">
        {guide.progress.done}/{guide.progress.total}
      </span>
      <button onClick={guide.open}>open guide</button>
    </>
  );
};

const Harness: React.FC<{ page: string; scan?: ScanAction | null; initialOpen?: boolean }> = ({
  page,
  scan = null,
  initialOpen = false,
}) => {
  const [open, setOpen] = useState(initialOpen);
  return (
    <ScanActionContext.Provider value={scan}>
      <FirstRunGuideProvider open={open} onOpenChange={setOpen} currentPage={page}>
        <Probe />
      </FirstRunGuideProvider>
    </ScanActionContext.Provider>
  );
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(preferencesApi.get).mockResolvedValue(null);
  vi.mocked(preferencesApi.put).mockResolvedValue({ kind: 'first_run_guide', value: {}, updated_at: '' });
});

describe('FirstRunGuideProvider', () => {
  it('reads the per-user state from the first_run_guide preference', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue(SCANNED);
    vi.mocked(preferencesApi.get).mockResolvedValue({
      kind: 'first_run_guide',
      value: { dismissed: false, viewedResults: true },
      updated_at: '',
    });
    render(<Harness page="dashboard" />);
    expect(preferencesApi.get).toHaveBeenCalledWith('first_run_guide');
    await waitFor(() => expect(screen.getByTestId('progress')).toHaveTextContent('3/5'));
  });

  it('completes the results step when Devices opens after a scan', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue(SCANNED);
    const { rerender } = render(<Harness page="dashboard" />);
    await waitFor(() => expect(screen.getByTestId('progress')).toHaveTextContent('2/5'));
    rerender(<Harness page="devices" />);
    await waitFor(() => expect(screen.getByTestId('progress')).toHaveTextContent('3/5'));
    await waitFor(() =>
      expect(preferencesApi.put).toHaveBeenCalledWith('first_run_guide', {
        dismissed: false,
        viewedResults: true,
      })
    );
  });

  it('does not complete the results step before a scan', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue({ ...SCANNED, has_scan: false });
    render(<Harness page="topology" />);
    await waitFor(() => expect(screen.getByTestId('progress')).toHaveTextContent('1/5'));
    await new Promise((r) => setTimeout(r, 600));
    expect(preferencesApi.put).not.toHaveBeenCalled();
  });

  it('reloads the step data when a scan finishes', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue({ ...SCANNED, has_scan: false });
    const scan: ScanAction = { startScan: vi.fn(), scanning: true };
    const { rerender } = render(<Harness page="dashboard" scan={scan} />);
    await waitFor(() => expect(bootstrapApi.getStatus).toHaveBeenCalledTimes(1));
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue(SCANNED);
    rerender(<Harness page="dashboard" scan={{ ...scan, scanning: false }} />);
    await waitFor(() => expect(bootstrapApi.getStatus).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getByTestId('progress')).toHaveTextContent('2/5'));
  });

  it('opens the dialog and starts a scan from it', async () => {
    const user = userEvent.setup();
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue({ ...SCANNED, has_scan: false });
    const scan: ScanAction = { startScan: vi.fn(), scanning: false };
    render(<Harness page="dashboard" scan={scan} />);
    await user.click(screen.getByRole('button', { name: 'open guide' }));
    await user.click(await screen.findByRole('button', { name: 'Start Scan' }));
    expect(scan.startScan).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('keeps working when the status cannot load', async () => {
    vi.mocked(bootstrapApi.getStatus).mockRejectedValue(new Error('offline'));
    render(<Harness page="dashboard" initialOpen />);
    await act(async () => {
      await Promise.resolve();
    });
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    expect(screen.getByTestId('progress')).toHaveTextContent('0/5');
  });
});
