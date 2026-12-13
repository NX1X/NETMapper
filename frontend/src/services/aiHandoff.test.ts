// Tests for the aiHandoff singleton

import { describe, it, expect, beforeEach } from 'vitest';
import { setPendingAiQuery, takePendingAiQuery } from './aiHandoff';

// Reset singleton state before each test by draining any leftover value.
beforeEach(() => {
  takePendingAiQuery();
});

describe('aiHandoff', () => {
  it('returns null when nothing has been set', () => {
    expect(takePendingAiQuery()).toBeNull();
  });

  it('returns the stored query after setPendingAiQuery', () => {
    setPendingAiQuery('show all switches');
    expect(takePendingAiQuery()).toBe('show all switches');
  });

  it('clears the value after a single read (one-shot semantics)', () => {
    setPendingAiQuery('how many devices?');
    takePendingAiQuery();
    expect(takePendingAiQuery()).toBeNull();
  });

  it('overwrites a previous value when called twice before reading', () => {
    setPendingAiQuery('first query');
    setPendingAiQuery('second query');
    expect(takePendingAiQuery()).toBe('second query');
  });

  it('stores an empty string correctly', () => {
    setPendingAiQuery('');
    expect(takePendingAiQuery()).toBe('');
  });
});
