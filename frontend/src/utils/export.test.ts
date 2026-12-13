// CSV serialiser tests.
//
// Verifies RFC 4180 escaping: fields with comma / quote / newline are
// quoted; embedded quotes are doubled; rows joined with CRLF.

import { describe, expect, it } from 'vitest';
import { escapeCsvField, toCsv } from './export';

describe('escapeCsvField', () => {
  it('passes plain ASCII through unchanged', () => {
    expect(escapeCsvField('hello')).toBe('hello');
  });

  it('renders null/undefined as empty', () => {
    expect(escapeCsvField(null)).toBe('');
    expect(escapeCsvField(undefined)).toBe('');
  });

  it('quotes a field containing a comma', () => {
    expect(escapeCsvField('a,b')).toBe('"a,b"');
  });

  it('quotes and doubles an embedded double quote', () => {
    expect(escapeCsvField('say "hi"')).toBe('"say ""hi"""');
  });

  it('quotes a field containing a newline', () => {
    expect(escapeCsvField('line1\nline2')).toBe('"line1\nline2"');
  });

  it('round-trips a field containing comma + quote + newline together', () => {
    // Round-trip via a minimal RFC 4180 reader: the parsed string must
    // equal the original.
    const original = 'a,"b"\nc';
    const escaped = escapeCsvField(original);
    expect(escaped).toBe('"a,""b""\nc"');
    // Strip outer quotes, undouble inner ones.
    expect(escaped.slice(1, -1).replace(/""/g, '"')).toBe(original);
  });
});

describe('toCsv', () => {
  it('emits header + rows separated by CRLF', () => {
    const out = toCsv(
      ['name', 'value'],
      [
        ['alpha', 1],
        ['beta', 2],
      ]
    );
    expect(out).toBe('name,value\r\nalpha,1\r\nbeta,2');
  });

  it('escapes problematic cells inside a row', () => {
    const out = toCsv(['a', 'b'], [['x,y', 'z"q']]);
    expect(out).toBe('a,b\r\n"x,y","z""q"');
  });
});
