// Vitest global setup: register @testing-library/jest-dom matchers
// (toBeInTheDocument, toHaveTextContent, ...) and ensure each test gets
// a clean DOM.

import '@testing-library/jest-dom/vitest';
import { afterEach, vi } from 'vitest';
import { cleanup } from '@testing-library/react';

// Node 26 ships an experimental built-in `localStorage` global that is
// only wired up when `--localstorage-file=...` is passed; without the
// flag it shadows jsdom's window.localStorage with an unusable stub.
// Install a deterministic in-memory store on BOTH `window` and
// `globalThis` so production code that calls the bare `localStorage`
// (services/authStore.ts, ThemeContext) works under test regardless of
// which reference the bundler picks up.
class MemoryStorage implements Storage {
  private store = new Map<string, string>();
  get length(): number {
    return this.store.size;
  }
  clear(): void {
    this.store.clear();
  }
  getItem(key: string): string | null {
    return this.store.has(key) ? this.store.get(key)! : null;
  }
  key(index: number): string | null {
    return Array.from(this.store.keys())[index] ?? null;
  }
  removeItem(key: string): void {
    this.store.delete(key);
  }
  setItem(key: string, value: string): void {
    this.store.set(key, String(value));
  }
}

const sharedStorage = new MemoryStorage();
vi.stubGlobal('localStorage', sharedStorage);
if (typeof window !== 'undefined') {
  Object.defineProperty(window, 'localStorage', {
    value: sharedStorage,
    writable: true,
    configurable: true,
  });
}

afterEach(() => {
  cleanup();
  // Keep each test independent: drop any storage written by code under
  // test (ThemeContext, etc.). C2: authStore no longer uses localStorage.
  sharedStorage.clear();
});
