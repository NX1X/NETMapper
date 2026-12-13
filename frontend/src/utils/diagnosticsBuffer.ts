// diagnosticsBuffer.ts - lightweight ring buffer for recent console errors.
//
// Registered at app boot in main.tsx via window.addEventListener('error', ...)
// and window.addEventListener('unhandledrejection', ...). The buffer holds at
// most MAX_ENTRIES entries; oldest entries are evicted when the cap is reached.
// This is intentionally free of React state so it works before the React tree
// mounts and stays available across re-renders without prop drilling.

const MAX_ENTRIES = 5;

const buffer: string[] = [];

export function pushError(msg: string): void {
  if (buffer.length >= MAX_ENTRIES) {
    buffer.shift();
  }
  buffer.push(msg);
}

export function getRecent(): string[] {
  return [...buffer];
}

export function clearBuffer(): void {
  buffer.length = 0;
}
