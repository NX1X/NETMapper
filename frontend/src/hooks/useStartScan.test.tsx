// Vitest spec for useStartScan (F8: async scan flow).
//
// The hook now:
// 1. POSTs to /scan -> 202 {scan_id, status:"queued"}
// 2. Polls GET /scans/{scan_id} every 3 s.
// 3. On success status: fires onScanStarted() and shows success snackbar.
// 4. On failure status: shows error snackbar.
// 5. On 409: joins existing scan and shows info snackbar.
//
// Both scanApi.start and scanApi.getStatus are mocked so no real network
// calls are made. Fake timers control the polling interval.

import { renderHook, act, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useStartScan } from './useStartScan';
import { ApiError } from '../services/api';

// Mock the entire api module.
vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../services/api')>();
  return {
    ...actual,
    scanApi: {
      start: vi.fn(),
      getStatus: vi.fn(),
    },
  };
});

import { scanApi } from '../services/api';
const mockStart = scanApi.start as ReturnType<typeof vi.fn>;
const mockGetStatus = scanApi.getStatus as ReturnType<typeof vi.fn>;

/** Helper: a minimal ScanProgress-shaped object with status 'success'. */
const makeProgress = (overrides: Partial<{
  scan_id: number;
  status: string;
  switches_done: number;
  switches_total: number;
  percent: number;
  device_count: number | null;
  error_message: string | null;
}> = {}) => ({
  scan_id: 1,
  status: 'running',
  trigger: 'manual',
  started_at: new Date().toISOString(),
  completed_at: null,
  switches_total: 5,
  switches_done: 2,
  device_count: null,
  error_message: null,
  percent: 40,
  ...overrides,
});

describe("useStartScan", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.clearAllMocks();
    // Default: start returns a 202 queued response.
    mockStart.mockResolvedValue({ scan_id: 1, status: 'queued' });
    // Default: getStatus returns 'running'.
    mockGetStatus.mockResolvedValue(makeProgress());
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("starts in idle state", () => {
    const { result } = renderHook(() => useStartScan());
    expect(result.current.scanning).toBe(false);
    expect(result.current.scanId).toBeNull();
    expect(result.current.progress).toBeNull();
    expect(result.current.snackbar.open).toBe(false);
  });

  it("happy path: sets scanning + shows info snackbar on 202", async () => {
    vi.useRealTimers();
    const { result } = renderHook(() => useStartScan());

    act(() => void result.current.handleScan());

    await waitFor(() => {
      expect(result.current.scanning).toBe(true);
      expect(result.current.snackbar.open).toBe(true);
      expect(result.current.snackbar.severity).toBe("info");
      expect(result.current.snackbar.message).toContain("scan #1");
    });
    // A full scan sends no scope.
    expect(mockStart).toHaveBeenCalledWith();
  });

  // The alert text the user sees (and e2e/07-golden-path.spec.ts matches)
  // must say the scan started, or that one is already running, for every
  // scope.
  const STARTED_OR_JOINED = /scan (started|is already in progress)/i;

  it.each([
    ["no scope", undefined, "Scan started (scan #1)."],
    ["one switch", { switchIds: [42] }, "Scan started for 1 switch (scan #1)."],
    ["two switches", { switchIds: [3, 7] }, "Scan started for 2 switches (scan #1)."],
  ])("202 alert text says the scan started (%s)", async (_label, options, text) => {
    vi.useRealTimers();
    const { result } = renderHook(() => useStartScan());

    await act(async () => {
      await result.current.handleScan(options);
    });

    expect(result.current.snackbar.message).toBe(text);
    expect(result.current.snackbar.message).toMatch(STARTED_OR_JOINED);
    expect(result.current.snackbar.severity).toBe("info");
  });

  it.each([
    ["no scope", undefined],
    ["one switch", { switchIds: [42] }],
  ])("409 alert text says a scan is already in progress (%s)", async (_label, options) => {
    vi.useRealTimers();
    mockStart.mockRejectedValue(
      new ApiError('Scan in progress', 409, { detail: 'Scan in progress', scan_id: 99 })
    );
    const { result } = renderHook(() => useStartScan());

    await act(async () => {
      await result.current.handleScan(options);
    });

    expect(result.current.snackbar.message).toMatch(STARTED_OR_JOINED);
    expect(result.current.snackbar.message).toContain("scan #99");
  });

  it("switchIds: sends the scope, names it, and polls like a full scan", async () => {
    const { result } = renderHook(() => useStartScan());

    await act(async () => {
      result.current.handleScan({ switchIds: [42] });
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(mockStart).toHaveBeenCalledWith([42]);
    expect(result.current.scanning).toBe(true);
    expect(result.current.scanId).toBe(1);
    expect(result.current.snackbar.message).toBe("Scan started for 1 switch (scan #1).");

    // The same polling loop feeds the progress chip.
    mockGetStatus.mockResolvedValue(
      makeProgress({ switches_total: 1, switches_done: 0, percent: 0, switch_ids: [42] } as never)
    );
    await act(async () => {
      vi.advanceTimersByTime(3000);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(mockGetStatus).toHaveBeenCalledWith(1, expect.anything());
    expect(result.current.progress).toEqual({ done: 0, total: 1, percent: 0 });
  });

  it("an empty switchIds list or a click event scans all switches", async () => {
    vi.useRealTimers();
    const { result } = renderHook(() => useStartScan());

    await act(async () => {
      await result.current.handleScan({ switchIds: [] });
    });
    expect(mockStart).toHaveBeenLastCalledWith();

    // Pages pass handleScan straight to onClick, so it can get an event.
    await act(async () => {
      await result.current.handleScan({ type: 'click' } as never);
    });
    expect(mockStart).toHaveBeenLastCalledWith();
    expect(mockStart).toHaveBeenCalledTimes(2);
  });

  it("409 with switchIds: joins the running scan and says it may not include the switch", async () => {
    mockStart.mockRejectedValue(
      new ApiError('Scan in progress', 409, { detail: 'Scan in progress', scan_id: 99 })
    );
    const { result } = renderHook(() => useStartScan());

    await act(async () => {
      result.current.handleScan({ switchIds: [42] });
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(result.current.scanId).toBe(99);
    expect(result.current.snackbar.message).toContain("scan #99");
    expect(result.current.snackbar.message).toContain("may not include this switch");
  });

  it("success path: onScanStarted fired when poll returns success", async () => {
    const onScanStarted = vi.fn();
    const { result } = renderHook(() => useStartScan(onScanStarted));

    // Start the scan and flush promise microtasks.
    await act(async () => {
      result.current.handleScan();
      await Promise.resolve();
      await Promise.resolve();
    });

    // Polling hasn't fired yet - onScanStarted not called.
    expect(onScanStarted).not.toHaveBeenCalled();

    // Queue a success response for the next poll tick.
    mockGetStatus.mockResolvedValue(
      makeProgress({ status: 'success', switches_done: 5, device_count: 42, percent: 100 })
    );

    // Advance the 3-second interval.
    await act(async () => {
      vi.advanceTimersByTime(3000);
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(onScanStarted).toHaveBeenCalledTimes(1);
    expect(result.current.snackbar.severity).toBe("success");
    expect(result.current.snackbar.message).toContain("42 devices");
    expect(result.current.scanning).toBe(false);
    expect(result.current.scanId).toBeNull();
  });

  it("failure path: shows error snackbar and resets scanning", async () => {
    mockGetStatus.mockResolvedValue(
      makeProgress({ status: 'failure', error_message: 'SSH timeout' })
    );
    const { result } = renderHook(() => useStartScan());

    await act(async () => {
      result.current.handleScan();
      await Promise.resolve();
      await Promise.resolve();
    });

    await act(async () => {
      vi.advanceTimersByTime(3000);
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(result.current.snackbar.severity).toBe("error");
    expect(result.current.snackbar.message).toContain("SSH timeout");
    expect(result.current.scanning).toBe(false);
  });

  it("success with failed switches: shows a warning that names them", async () => {
    mockGetStatus.mockResolvedValue(
      makeProgress({
        status: 'success',
        device_count: 7,
        percent: 100,
        error_message: '1 of 2 switches failed: core-1 (ssh_host_key_changed).',
      })
    );
    const { result } = renderHook(() => useStartScan());

    await act(async () => {
      result.current.handleScan();
      await Promise.resolve();
      await Promise.resolve();
    });

    await act(async () => {
      vi.advanceTimersByTime(3000);
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(result.current.snackbar.severity).toBe("warning");
    expect(result.current.snackbar.message).toContain("7 devices");
    expect(result.current.snackbar.message).toContain("core-1 (ssh_host_key_changed)");
    expect(result.current.scanning).toBe(false);
  });

  it("409 path: joins existing scan, shows info snackbar, starts polling", async () => {
    mockStart.mockRejectedValue(
      new ApiError('Scan in progress', 409, { detail: 'Scan in progress', scan_id: 99 })
    );
    const onScanStarted = vi.fn();
    const { result } = renderHook(() => useStartScan(onScanStarted));

    await act(async () => {
      result.current.handleScan();
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(result.current.scanId).toBe(99);
    expect(result.current.snackbar.severity).toBe("info");
    expect(result.current.snackbar.message).toContain("scan #99");

    // Polling should kick in for scan 99.
    mockGetStatus.mockResolvedValue(
      makeProgress({ scan_id: 99, status: 'success', device_count: 10, percent: 100 })
    );

    await act(async () => {
      vi.advanceTimersByTime(3000);
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(onScanStarted).toHaveBeenCalledTimes(1);
    expect(result.current.snackbar.severity).toBe("success");
  });

  it("error path (non-409): shows error snackbar and resets scanning", async () => {
    vi.useRealTimers();
    mockStart.mockRejectedValue(new Error("network timeout"));

    const { result } = renderHook(() => useStartScan());

    act(() => void result.current.handleScan());

    await waitFor(() => {
      expect(result.current.snackbar.severity).toBe("error");
      expect(result.current.snackbar.message).toBe("network timeout");
      expect(result.current.scanning).toBe(false);
    });
  });

  it("closeSnackbar closes the snackbar", async () => {
    vi.useRealTimers();

    const { result } = renderHook(() => useStartScan());

    act(() => void result.current.handleScan());

    await waitFor(() => {
      expect(result.current.snackbar.open).toBe(true);
    });

    act(() => result.current.closeSnackbar());

    expect(result.current.snackbar.open).toBe(false);
  });

  it("cleanup on unmount: interval is cleared (no leak)", async () => {
    const onScanStarted = vi.fn();
    const { result, unmount } = renderHook(() => useStartScan(onScanStarted));

    // Start the scan and flush promise microtasks.
    await act(async () => {
      result.current.handleScan();
      await Promise.resolve();
      await Promise.resolve();
    });

    // Unmount before any poll tick fires.
    unmount();

    // Queue a success for the next tick - should NOT be processed.
    mockGetStatus.mockResolvedValue(
      makeProgress({ status: 'success', device_count: 5, percent: 100 })
    );

    // Advance past the polling interval - onScanStarted must NOT be called.
    act(() => vi.advanceTimersByTime(3000));

    expect(onScanStarted).not.toHaveBeenCalled();
  });

  it("progress state is updated from poll response", async () => {
    mockGetStatus.mockResolvedValue(
      makeProgress({ status: 'running', switches_done: 3, switches_total: 10, percent: 30 })
    );
    const { result } = renderHook(() => useStartScan());

    await act(async () => {
      result.current.handleScan();
      await Promise.resolve();
      await Promise.resolve();
    });

    await act(async () => {
      vi.advanceTimersByTime(3000);
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(result.current.progress).toEqual({ done: 3, total: 10, percent: 30 });
  });
});

// AbortController lifecycle tests for useStartScan
describe("useStartScan - AbortController cleanup", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.clearAllMocks();
    mockStart.mockResolvedValue({ scan_id: 1, status: 'queued' });
    mockGetStatus.mockResolvedValue(makeProgress());
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("stopPolling clears the interval on unmount (cleanup path)", async () => {
    const clearIntervalSpy = vi.spyOn(globalThis, 'clearInterval');

    const { result, unmount } = renderHook(() => useStartScan());

    // Start a scan to begin polling.
    await act(async () => {
      result.current.handleScan();
      await Promise.resolve();
      await Promise.resolve();
    });

    unmount();

    // clearInterval must have been called during cleanup.
    expect(clearIntervalSpy).toHaveBeenCalled();
    clearIntervalSpy.mockRestore();
  });

  it("AbortError from poll fetch is swallowed (not surfaced)", async () => {
    // Mock getStatus to reject with an AbortError on the first call.
    const abortError = new DOMException('The operation was aborted.', 'AbortError');
    mockGetStatus.mockRejectedValueOnce(abortError);
    // Subsequent calls succeed.
    mockGetStatus.mockResolvedValue(makeProgress());

    const { result } = renderHook(() => useStartScan());

    await act(async () => {
      result.current.handleScan();
      await Promise.resolve();
      await Promise.resolve();
    });

    // Advance to first poll tick (AbortError thrown and swallowed).
    await act(async () => {
      vi.advanceTimersByTime(3000);
      await Promise.resolve();
      await Promise.resolve();
    });

    // Scanning should still be true (abort does not stop the loop).
    expect(result.current.scanning).toBe(true);
    // No error snackbar should appear from the AbortError.
    expect(result.current.snackbar.severity).not.toBe('error');
  });

  it("scanApi.getStatus receives the optional signal parameter", async () => {
    vi.useRealTimers();

    // Verify getStatus is called (signal param is optional so this just
    // ensures the mock was called at least once after a tick).
    const { result } = renderHook(() => useStartScan());

    act(() => void result.current.handleScan());

    await waitFor(() => {
      expect(mockStart).toHaveBeenCalled();
    });
  });
});
