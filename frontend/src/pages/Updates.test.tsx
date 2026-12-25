// Tests for Settings > Updates (#/updates).
//
// The page must say clearly which state the check is in (up to date,
// update available, off, failed), show a Breaking warning and the skipped
// versions, give the four release.env values to copy, and never offer to run
// the upgrade itself.

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Updates } from './Updates';
import { UPGRADE_GUIDE_HREF, UPGRADE_GUIDE_ONLINE, updateStatus } from './updatesStatus';
import { ApiError } from '../services/client';
import type { UpdateCheckResponse, UpdateReleaseDetails } from '../types';

vi.mock('../services/api', () => ({
  updateCheckApi: {
    get: vi.fn(),
    refresh: vi.fn(),
  },
}));

const { updateCheckApi } = await import('../services/api');

const DIGEST_A = `sha256:${'a'.repeat(64)}`;
const DIGEST_B = `sha256:${'b'.repeat(64)}`;
const DIGEST_C = `sha256:${'c'.repeat(64)}`;

function details(over: Partial<UpdateReleaseDetails> = {}): UpdateReleaseDetails {
  return {
    latest_version: '0.5.0',
    is_newer: true,
    release_date: '2026-12-20T10:00:00Z',
    release_url: 'https://github.com/NX1X/NETMapper/releases/tag/v0.5.0',
    release_notes: '## Changes\n\n- Faster scans',
    release_notes_truncated: false,
    breaking: false,
    skipped_versions: [],
    skipped_versions_complete: true,
    release_env: {
      NETMAPPER_VERSION: '0.5.0',
      NETMAPPER_BACKEND_DIGEST: DIGEST_A,
      NETMAPPER_FRONTEND_DIGEST: DIGEST_B,
      NETMAPPER_POSTGRES_DIGEST: DIGEST_C,
    },
    release_env_error: null,
    ...over,
  };
}

function response(over: Partial<UpdateCheckResponse> = {}): UpdateCheckResponse {
  return {
    result: null,
    checked_at: '2026-12-25T08:00:00+00:00',
    current_version: '0.4.0',
    enabled: true,
    error: null,
    details: null,
    details_error: null,
    refresh_cooldown_seconds: 60,
    next_refresh_at: null,
    ...over,
  };
}

afterEach(() => {
  vi.clearAllMocks();
});

describe('updateStatus', () => {
  it('derives each state', () => {
    expect(updateStatus(response({ enabled: false })).status).toBe('off');
    expect(updateStatus(response({ details: details() })).status).toBe('available');
    expect(updateStatus(response({ details: details({ is_newer: false }) })).status).toBe('current');
    expect(updateStatus(response()).status).toBe('pending');
    expect(updateStatus(response({ details_error: 'GitHub answered HTTP 500.' }))).toEqual({
      status: 'failed',
      reason: 'GitHub answered HTTP 500.',
    });
  });
});

describe('<Updates />', () => {
  it('shows up to date without upgrade steps', async () => {
    vi.mocked(updateCheckApi.get).mockResolvedValue(
      response({
        current_version: '0.5.0',
        details: details({ is_newer: false, release_env: {} }),
      }),
    );
    render(<Updates />);
    expect(await screen.findByTestId('updates-status')).toHaveTextContent('Up to date');
    expect(screen.queryByTestId('updates-steps')).not.toBeInTheDocument();
    expect(screen.queryByTestId('updates-breaking')).not.toBeInTheDocument();
    // The upgrade guide links are always there.
    expect(screen.getByRole('link', { name: 'Upgrade guide' })).toHaveAttribute(
      'href',
      UPGRADE_GUIDE_HREF,
    );
    expect(screen.getByRole('link', { name: /open online/i })).toHaveAttribute(
      'href',
      UPGRADE_GUIDE_ONLINE,
    );
    expect(UPGRADE_GUIDE_ONLINE).toBe('https://netmapper.nx1xlab.dev/docs/operations#upgrade');
  });

  it('shows an update with Breaking notes, skipped versions and the values', async () => {
    vi.mocked(updateCheckApi.get).mockResolvedValue(
      response({
        details: details({
          breaking: true,
          release_notes: '**Upgrade notes (Breaking):** move the volume first.',
          skipped_versions: ['0.4.1', '0.4.2'],
        }),
      }),
    );
    render(<Updates />);
    expect(await screen.findByTestId('updates-status')).toHaveTextContent('Update available');
    expect(screen.getByTestId('updates-breaking')).toHaveTextContent(/breaking changes/i);
    const skipped = screen.getByTestId('updates-skipped');
    expect(skipped).toHaveTextContent('0.4.1');
    expect(screen.getByRole('link', { name: '0.4.2' })).toHaveAttribute(
      'href',
      'https://github.com/NX1X/NETMapper/releases/tag/v0.4.2',
    );

    const steps = screen.getByTestId('updates-steps');
    expect(steps).toHaveTextContent('scripts/backup.sh');
    expect(steps).toHaveTextContent('scripts/upgrade.sh');
    expect(screen.getByTestId('updates-release-env').textContent).toBe(
      [
        'NETMAPPER_VERSION=0.5.0',
        `NETMAPPER_BACKEND_DIGEST=${DIGEST_A}`,
        `NETMAPPER_FRONTEND_DIGEST=${DIGEST_B}`,
        `NETMAPPER_POSTGRES_DIGEST=${DIGEST_C}`,
      ].join('\n'),
    );
    expect(screen.getByTestId('updates-command').textContent).toBe(
      `scripts/upgrade.sh 0.5.0 ${DIGEST_A} ${DIGEST_B} ${DIGEST_C}`,
    );
    // Release notes rendered as markdown (bold text, not asterisks).
    expect(screen.getByTestId('updates-notes')).toHaveTextContent('Upgrade notes (Breaking):');
    expect(screen.getByTestId('updates-notes').textContent).not.toContain('**');
    expect(screen.getByRole('link', { name: /release 0\.5\.0 on github/i })).toHaveAttribute(
      'href',
      'https://github.com/NX1X/NETMapper/releases/tag/v0.5.0',
    );
    // Nothing on the page runs the upgrade.
    expect(screen.queryByRole('button', { name: /^(upgrade|install|update now)/i })).toBeNull();
  });

  it('copies the release.env values', async () => {
    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue();
    vi.mocked(updateCheckApi.get).mockResolvedValue(response({ details: details() }));
    render(<Updates />);
    await user.click(await screen.findByRole('button', { name: 'Copy the release.env values' }));
    expect(writeText).toHaveBeenCalledWith(expect.stringContaining('NETMAPPER_VERSION=0.5.0'));
  });

  it('shows the check as off, without Check now', async () => {
    vi.mocked(updateCheckApi.get).mockResolvedValue(response({ enabled: false, checked_at: null }));
    render(<Updates />);
    expect(await screen.findByTestId('updates-status')).toHaveTextContent('Update check off');
    expect(screen.getByTestId('updates-off')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /check now/i })).not.toBeInTheDocument();
  });

  it('shows a failed check with its reason', async () => {
    vi.mocked(updateCheckApi.get).mockResolvedValue(
      response({
        error: 'Could not reach Docker Hub (network error or timeout).',
        details_error: 'GitHub refused the request (HTTP 403, rate limit). Try again later.',
      }),
    );
    render(<Updates />);
    expect(await screen.findByTestId('updates-status')).toHaveTextContent('Check failed');
    expect(screen.getByTestId('updates-failed')).toHaveTextContent('HTTP 403, rate limit');
    expect(screen.queryByTestId('updates-steps')).not.toBeInTheDocument();
  });

  it('runs Check now and shows the cooldown message', async () => {
    const user = userEvent.setup();
    vi.mocked(updateCheckApi.get).mockResolvedValue(response());
    vi.mocked(updateCheckApi.refresh)
      .mockResolvedValueOnce(response({ details: details({ is_newer: false }) }))
      .mockRejectedValueOnce(new ApiError('Too many', 429, {}));
    render(<Updates />);
    const button = await screen.findByRole('button', { name: /check now/i });
    await user.click(button);
    await waitFor(() =>
      expect(screen.getByTestId('updates-status')).toHaveTextContent('Up to date'),
    );
    await user.click(button);
    expect(await screen.findByTestId('updates-refresh-message')).toHaveTextContent(
      /try again in a minute/i,
    );
    expect(updateCheckApi.refresh).toHaveBeenCalledTimes(2);
  });

  it('shows a load error', async () => {
    vi.mocked(updateCheckApi.get).mockRejectedValue(new Error('HTTP 500'));
    render(<Updates />);
    expect(await screen.findByTestId('updates-load-error')).toHaveTextContent('HTTP 500');
  });
});
