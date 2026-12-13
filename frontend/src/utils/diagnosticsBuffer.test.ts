// Unit tests for the diagnosticsBuffer ring buffer.
//
// Verifies that: the buffer starts empty, pushError appends entries,
// entries beyond MAX_ENTRIES (5) evict the oldest, getRecent returns a
// shallow copy, and clearBuffer resets to empty.

import { afterEach, describe, expect, it } from 'vitest';
import { clearBuffer, getRecent, pushError } from './diagnosticsBuffer';

afterEach(() => {
  clearBuffer();
});

describe('diagnosticsBuffer', () => {
  it('starts empty', () => {
    expect(getRecent()).toEqual([]);
  });

  it('pushError appends a message', () => {
    pushError('error one');
    expect(getRecent()).toEqual(['error one']);
  });

  it('keeps the last 5 entries and evicts the oldest', () => {
    for (let i = 1; i <= 6; i++) {
      pushError(`error ${i}`);
    }
    const recent = getRecent();
    expect(recent).toHaveLength(5);
    expect(recent[0]).toBe('error 2');
    expect(recent[4]).toBe('error 6');
  });

  it('getRecent returns a copy (mutations do not affect the buffer)', () => {
    pushError('x');
    const copy = getRecent();
    copy.push('mutated');
    expect(getRecent()).toHaveLength(1);
  });

  it('clearBuffer resets to empty', () => {
    pushError('a');
    pushError('b');
    clearBuffer();
    expect(getRecent()).toEqual([]);
  });
});
