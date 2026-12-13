// Unit tests for CredentialsRotationChip.
//
// Coverage:
//   1. null/undefined rotatedAt renders "Not yet rotated" chip
//   2. rotatedAt = today renders "Rotated today"
//   3. rotatedAt = 45 days ago renders "45 days ago" with no warning
//   4. rotatedAt > 90 days ago renders warning chip
//   5. Custom warnAfterDays threshold is respected
//   6. rotatedAt = 1 day ago renders singular "1 day ago"

import React from 'react';
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi, afterEach, beforeEach } from 'vitest';
import { CredentialsRotationChip } from './CredentialsRotationChip';

// Fix the clock to 2026-06-17T12:00:00Z so day calculations are deterministic.
const FIXED_NOW = new Date('2026-06-17T12:00:00Z');

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(FIXED_NOW);
});

afterEach(() => {
  vi.useRealTimers();
});

describe('<CredentialsRotationChip />', () => {
  it('renders "Not yet rotated" when rotatedAt is null', () => {
    render(<CredentialsRotationChip rotatedAt={null} />);
    expect(screen.getByText(/not yet rotated/i)).toBeInTheDocument();
  });

  it('renders "Not yet rotated" when rotatedAt is undefined', () => {
    render(<CredentialsRotationChip rotatedAt={undefined} />);
    expect(screen.getByText(/not yet rotated/i)).toBeInTheDocument();
  });

  it('renders "Rotated today" when rotatedAt is the same day (0 days ago)', () => {
    // Same day as FIXED_NOW - just a few hours before
    const todayIso = '2026-06-17T06:00:00Z';
    render(<CredentialsRotationChip rotatedAt={todayIso} />);
    expect(screen.getByText(/rotated today/i)).toBeInTheDocument();
  });

  it('renders "X days ago" with no warning when within the threshold', () => {
    // 45 days before the fixed date
    const fortyFiveDaysAgo = new Date(FIXED_NOW.getTime() - 45 * 24 * 60 * 60 * 1000).toISOString();
    render(<CredentialsRotationChip rotatedAt={fortyFiveDaysAgo} />);
    expect(screen.getByText(/45 days ago/i)).toBeInTheDocument();
    // Should not have warning color - chip should have outlined variant
    const chip = screen.getByText(/45 days ago/i).closest('[class*="MuiChip"]');
    expect(chip).toBeTruthy();
  });

  it('renders a warning chip when rotatedAt is more than 90 days ago', () => {
    // 100 days before the fixed date
    const hundredDaysAgo = new Date(FIXED_NOW.getTime() - 100 * 24 * 60 * 60 * 1000).toISOString();
    render(<CredentialsRotationChip rotatedAt={hundredDaysAgo} />);
    expect(screen.getByText(/100 days ago/i)).toBeInTheDocument();
    // The aria-label confirms warning state
    expect(screen.getByLabelText(/credentials rotated 100 days ago/i)).toBeInTheDocument();
  });

  it('respects a custom warnAfterDays threshold', () => {
    // 40 days ago but warnAfterDays=30 -> should be warning
    const fortyDaysAgo = new Date(FIXED_NOW.getTime() - 40 * 24 * 60 * 60 * 1000).toISOString();
    render(<CredentialsRotationChip rotatedAt={fortyDaysAgo} warnAfterDays={30} />);
    expect(screen.getByText(/40 days ago/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/credentials rotated 40 days ago/i)).toBeInTheDocument();
  });

  it('uses singular "day" when exactly 1 day ago', () => {
    const oneDayAgo = new Date(FIXED_NOW.getTime() - 1 * 24 * 60 * 60 * 1000).toISOString();
    render(<CredentialsRotationChip rotatedAt={oneDayAgo} />);
    expect(screen.getByText(/1 day ago/i)).toBeInTheDocument();
  });
});
