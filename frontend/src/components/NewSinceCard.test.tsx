// "New since your last visit": Dashboard summary counts, links, mark all
// as seen, and the tracker that records the visit.

import { act, render, renderHook, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { NewSinceCard } from './NewSinceCard';
import {
  parseApiTime,
  setVisitState,
  useLastVisit,
  useLastVisitTracker,
} from '../hooks/useLastVisit';
import type { VisitState } from '../types';

const { mockRecord, mockMarkSeen } = vi.hoisted(() => ({
  mockRecord: vi.fn(),
  mockMarkSeen: vi.fn(),
}));

vi.mock('../services/api', () => ({
  visitApi: { record: mockRecord, markSeen: mockMarkSeen },
}));

const PREVIOUS = '2026-12-20T08:00:00Z';

const state = (over: Partial<VisitState['summary']> = {}, previous: string | null = PREVIOUS): VisitState => ({
  previous_visit_at: previous,
  last_seen_at: '2026-12-21T08:00:00Z',
  new_visit: true,
  summary: {
    since: previous,
    devices_new: 3,
    alerts_new: 1,
    alerts_resolved: 2,
    switches_changed: 0,
    switch_ids_changed: [],
    scans_finished: 4,
    ...over,
  },
});

afterEach(() => {
  act(() => setVisitState(null));
  vi.clearAllMocks();
});

describe('<NewSinceCard />', () => {
  it('shows each non-zero count with a link to the filtered list', () => {
    act(() => setVisitState(state()));
    render(<NewSinceCard />);
    expect(screen.getByTestId('new-since-devices')).toHaveTextContent('3 new devices');
    expect(screen.getByTestId('new-since-devices')).toHaveAttribute('href', '#/devices?new=1');
    expect(screen.getByTestId('new-since-alerts')).toHaveTextContent('1 new alert');
    expect(screen.getByTestId('new-since-alerts')).toHaveAttribute('href', '#/alerts?new=1');
    expect(screen.getByTestId('new-since-resolved')).toHaveAttribute('href', '#/alerts?resolved=1');
    expect(screen.getByTestId('new-since-scans')).toHaveTextContent('4 finished scans');
    expect(screen.getByTestId('new-since-scans')).toHaveAttribute('href', '#/scan-diff');
    // Zero counts are not listed.
    expect(screen.queryByTestId('new-since-switches')).not.toBeInTheDocument();
  });

  it('hides counts the user may not read (null)', () => {
    act(() => setVisitState(state({ alerts_new: null, alerts_resolved: null })));
    render(<NewSinceCard />);
    expect(screen.queryByTestId('new-since-alerts')).not.toBeInTheDocument();
    expect(screen.queryByTestId('new-since-resolved')).not.toBeInTheDocument();
    expect(screen.getByTestId('new-since-devices')).toBeInTheDocument();
  });

  it('is hidden on the first visit', () => {
    act(() => setVisitState(state({}, null)));
    render(<NewSinceCard />);
    expect(screen.queryByTestId('new-since-card')).not.toBeInTheDocument();
  });

  it('says nothing is new when every count is zero', () => {
    act(() =>
      setVisitState(
        state({ devices_new: 0, alerts_new: 0, alerts_resolved: 0, scans_finished: 0 })
      )
    );
    render(<NewSinceCard />);
    expect(screen.getByText('Nothing new since your last visit.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /mark all as seen/i })).not.toBeInTheDocument();
  });

  it('"Mark all as seen" calls the API and clears the counts', async () => {
    const seen = state(
      { devices_new: 0, alerts_new: 0, alerts_resolved: 0, scans_finished: 0 },
      '2026-12-21T09:00:00Z'
    );
    mockMarkSeen.mockResolvedValue(seen);
    act(() => setVisitState(state()));
    const user = userEvent.setup();
    render(<NewSinceCard />);
    await user.click(screen.getByRole('button', { name: /mark all as seen/i }));
    expect(mockMarkSeen).toHaveBeenCalledTimes(1);
    expect(await screen.findByText('Nothing new since your last visit.')).toBeInTheDocument();
  });

  it('shows an error when marking as seen fails', async () => {
    mockMarkSeen.mockRejectedValue(new Error('boom'));
    act(() => setVisitState(state()));
    const user = userEvent.setup();
    render(<NewSinceCard />);
    await user.click(screen.getByRole('button', { name: /mark all as seen/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/could not mark/i);
    expect(screen.getByTestId('new-since-devices')).toBeInTheDocument();
  });
});

describe('useLastVisit', () => {
  it('isNew compares with the previous visit', () => {
    act(() => setVisitState(state()));
    const { result } = renderHook(() => useLastVisit());
    expect(result.current.isNew('2026-12-20T09:00:00Z')).toBe(true);
    expect(result.current.isNew('2026-12-19T09:00:00Z')).toBe(false);
    // A timestamp without an offset is UTC.
    expect(result.current.isNew('2026-12-20T08:30:00')).toBe(true);
    expect(result.current.isNew(null)).toBe(false);
  });

  it('parseApiTime treats a bare timestamp as UTC', () => {
    expect(parseApiTime('2026-12-20T08:00:00')).toBe(Date.parse('2026-12-20T08:00:00Z'));
    expect(parseApiTime('nonsense')).toBeNull();
  });

  it('the tracker records the visit when enabled and clears it when signed out', async () => {
    mockRecord.mockResolvedValue(state());
    const { rerender } = renderHook(({ on }) => useLastVisitTracker(on), {
      initialProps: { on: true },
    });
    await waitFor(() => expect(mockRecord).toHaveBeenCalledTimes(1));
    const visit = renderHook(() => useLastVisit());
    await waitFor(() => expect(visit.result.current.previousVisitAt).not.toBeNull());
    rerender({ on: false });
    await waitFor(() => expect(visit.result.current.previousVisitAt).toBeNull());
  });

  it('the tracker ignores API errors', async () => {
    mockRecord.mockRejectedValue(new Error('offline'));
    renderHook(() => useLastVisitTracker(true));
    await waitFor(() => expect(mockRecord).toHaveBeenCalled());
    const { result } = renderHook(() => useLastVisit());
    expect(result.current.summary).toBeNull();
  });
});
