// Unit tests for AiCachePanel.
//
// Coverage:
//   1. Shows hit, miss, size/capacity, and TTL stats when data is loaded.
//   2. Computes hit rate correctly (hits / (hits + misses) as percent).
//   3. Shows "Cache appears to be disabled" when size, hits, and misses are all 0.
//   4. Clicking Refresh calls refetch and shows a success toast.
//   5. Shows an error message when the API call fails.
//   6. Shows loading placeholders while data is loading.

import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AiCacheStats } from '../types';

// ---------------------------------------------------------------------------
// Hoisted mocks
// ---------------------------------------------------------------------------

const { mockStats, mockUsePolling, mockPushToast } = vi.hoisted(() => ({
  mockStats: vi.fn(),
  mockUsePolling: vi.fn(),
  mockPushToast: vi.fn(),
}));

vi.mock('../services/api', () => ({
  aiCacheApi: {
    stats: mockStats,
  },
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: mockUsePolling,
}));

vi.mock('../hooks/useToast', () => ({
  useToast: () => mockPushToast,
}));

import { AiCachePanel } from './AiCachePanel';

afterEach(() => {
  vi.clearAllMocks();
});

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const SAMPLE_STATS: AiCacheStats = {
  hits: 80,
  misses: 20,
  size: 42,
  capacity: 500,
  ttl_seconds: 300,
};

const ZERO_STATS: AiCacheStats = {
  hits: 0,
  misses: 0,
  size: 0,
  capacity: 500,
  ttl_seconds: 300,
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('<AiCachePanel />', () => {
  it('renders hit/miss/capacity stats and 5 minute TTL when data is loaded', () => {
    const mockRefetch = vi.fn();
    mockUsePolling.mockReturnValue({
      data: SAMPLE_STATS,
      loading: false,
      error: null,
      refetch: mockRefetch,
    });

    render(<AiCachePanel />);

    expect(screen.getByTestId('ai-cache-panel')).toBeInTheDocument();

    // Individual stats
    expect(screen.getByTestId('stat-hits')).toHaveTextContent('80');
    expect(screen.getByTestId('stat-misses')).toHaveTextContent('20');
    // size/capacity
    expect(screen.getByTestId('stat-size-/-capacity')).toHaveTextContent('42 / 500');
    // TTL - 300 seconds = 5 minute window
    expect(screen.getByTestId('stat-ttl')).toHaveTextContent('5 minute window');
  });

  it('computes hit rate as hits / (hits + misses) percent', () => {
    mockUsePolling.mockReturnValue({
      data: SAMPLE_STATS,
      loading: false,
      error: null,
      refetch: vi.fn(),
    });

    render(<AiCachePanel />);

    // 80 / 100 = 80%
    expect(screen.getByTestId('stat-hit-rate')).toHaveTextContent('80%');
  });

  it('shows cache-disabled note when size, hits, and misses are all 0', () => {
    mockUsePolling.mockReturnValue({
      data: ZERO_STATS,
      loading: false,
      error: null,
      refetch: vi.fn(),
    });

    render(<AiCachePanel />);

    expect(screen.getByTestId('ai-cache-disabled-note')).toBeInTheDocument();
  });

  it('does NOT show cache-disabled note when there is activity', () => {
    mockUsePolling.mockReturnValue({
      data: SAMPLE_STATS,
      loading: false,
      error: null,
      refetch: vi.fn(),
    });

    render(<AiCachePanel />);

    expect(screen.queryByTestId('ai-cache-disabled-note')).not.toBeInTheDocument();
  });

  it('clicking Refresh calls refetch and shows a success toast', async () => {
    const user = userEvent.setup();
    const mockRefetch = vi.fn().mockResolvedValue(undefined);

    mockUsePolling.mockReturnValue({
      data: SAMPLE_STATS,
      loading: false,
      error: null,
      refetch: mockRefetch,
    });

    render(<AiCachePanel />);

    await user.click(screen.getByTestId('ai-cache-refresh-btn'));

    await waitFor(() => {
      expect(mockRefetch).toHaveBeenCalledTimes(1);
    });
    expect(mockPushToast).toHaveBeenCalledWith('AI cache stats refreshed.', 'success');
  });

  it('shows an error message when the API call fails', () => {
    mockUsePolling.mockReturnValue({
      data: null,
      loading: false,
      error: new Error('Network error'),
      refetch: vi.fn(),
    });

    render(<AiCachePanel />);

    expect(screen.getByTestId('ai-cache-error')).toHaveTextContent('Network error');
  });

  it('shows loading placeholders while data is loading', () => {
    mockUsePolling.mockReturnValue({
      data: null,
      loading: true,
      error: null,
      refetch: vi.fn(),
    });

    render(<AiCachePanel />);

    // Stats should show '...' while loading
    expect(screen.getByTestId('stat-hits')).toHaveTextContent('...');
    expect(screen.getByTestId('stat-misses')).toHaveTextContent('...');
    expect(screen.getByTestId('stat-hit-rate')).toHaveTextContent('...');
  });
});
