// Unit tests for authStore's cookie-based helpers (C2).

import { describe, it, expect, afterEach } from 'vitest';
import { getCsrfToken, notifyAuthChanged, subscribeAuth } from '../services/authStore';

// Helper: set a cookie on document.cookie (jsdom supports this).
function setCookie(name: string, value: string): void {
  document.cookie = `${name}=${encodeURIComponent(value)}`;
}

function clearCookie(name: string): void {
  document.cookie = `${name}=; expires=Thu, 01 Jan 1970 00:00:00 GMT`;
}

describe('getCsrfToken', () => {
  afterEach(() => {
    clearCookie('csrf_token');
  });

  it('returns null when the csrf_token cookie is absent', () => {
    clearCookie('csrf_token');
    expect(getCsrfToken()).toBeNull();
  });

  it('returns the decoded cookie value when present', () => {
    setCookie('csrf_token', 'abc123');
    expect(getCsrfToken()).toBe('abc123');
  });

  it('decodes percent-encoded characters in the cookie value', () => {
    // If the browser or backend percent-encodes the cookie value, getCsrfToken
    // must decode it before returning. We set the raw (already-encoded) form
    // directly via document.cookie to simulate a cookie that arrived from the
    // server with a percent-encoded value.
    document.cookie = 'csrf_token=tok%2Fwith%2Fslashes';
    expect(getCsrfToken()).toBe('tok/with/slashes');
  });

  it('handles multiple cookies and extracts only csrf_token', () => {
    document.cookie = 'other_cookie=ignore_me';
    setCookie('csrf_token', 'target_value');
    expect(getCsrfToken()).toBe('target_value');
  });
});

describe('subscribeAuth / notifyAuthChanged', () => {
  it('calls registered listeners when notifyAuthChanged fires', () => {
    let called = 0;
    const unsub = subscribeAuth(() => { called++; });
    notifyAuthChanged();
    expect(called).toBe(1);
    unsub();
  });

  it('does not call listeners after unsubscribe', () => {
    let called = 0;
    const unsub = subscribeAuth(() => { called++; });
    unsub();
    notifyAuthChanged();
    expect(called).toBe(0);
  });

  it('supports multiple concurrent listeners', () => {
    const calls: string[] = [];
    const u1 = subscribeAuth(() => calls.push('a'));
    const u2 = subscribeAuth(() => calls.push('b'));
    notifyAuthChanged();
    expect(calls).toContain('a');
    expect(calls).toContain('b');
    u1();
    u2();
  });
});
