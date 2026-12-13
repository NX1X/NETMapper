import { describe, expect, it, vi, afterEach, beforeEach } from 'vitest';
import { relativeDate, absoluteDate } from '../utils/relativeDate';

describe('relativeDate', () => {
  const NOW = new Date('2026-06-04T12:00:00.000Z').getTime();

  beforeEach(() => {
    vi.spyOn(Date, 'now').mockReturnValue(NOW);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('returns empty string for null', () => {
    expect(relativeDate(null)).toBe('');
  });

  it('returns empty string for undefined', () => {
    expect(relativeDate(undefined)).toBe('');
  });

  it('returns empty string for empty string', () => {
    expect(relativeDate('')).toBe('');
  });

  it('returns empty string for invalid date string', () => {
    expect(relativeDate('not-a-date')).toBe('');
  });

  it('returns "just now" when less than 60 seconds ago', () => {
    const d = new Date(NOW - 30 * 1000);
    expect(relativeDate(d.toISOString())).toBe('just now');
  });

  it('returns minutes ago when less than 1 hour', () => {
    const d = new Date(NOW - 15 * 60 * 1000);
    expect(relativeDate(d.toISOString())).toBe('15m ago');
  });

  it('returns hours ago when less than 24 hours', () => {
    const d = new Date(NOW - 5 * 60 * 60 * 1000);
    expect(relativeDate(d.toISOString())).toBe('5h ago');
  });

  it('returns days ago when less than 30 days', () => {
    const d = new Date(NOW - 7 * 24 * 60 * 60 * 1000);
    expect(relativeDate(d.toISOString())).toBe('7d ago');
  });

  it('returns absolute date for dates older than 30 days', () => {
    const d = new Date(NOW - 31 * 24 * 60 * 60 * 1000);
    const result = relativeDate(d.toISOString());
    // Should return toLocaleDateString() - just verify it is non-empty and not a relative string
    expect(result).not.toBe('');
    expect(result).not.toMatch(/ago$/);
    expect(result).not.toBe('just now');
  });

  it('accepts a Date object directly', () => {
    const d = new Date(NOW - 2 * 60 * 1000);
    expect(relativeDate(d)).toBe('2m ago');
  });
});

describe('absoluteDate', () => {
  it('returns empty string for null', () => {
    expect(absoluteDate(null)).toBe('');
  });

  it('returns empty string for undefined', () => {
    expect(absoluteDate(undefined)).toBe('');
  });

  it('returns empty string for invalid date', () => {
    expect(absoluteDate('not-a-date')).toBe('');
  });

  it('returns a non-empty string for a valid ISO date', () => {
    const result = absoluteDate('2026-01-15T10:30:00.000Z');
    expect(result).not.toBe('');
  });
});
