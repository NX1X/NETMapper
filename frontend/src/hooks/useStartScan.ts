// useStartScan - shared hook for triggering an async network scan.
//
// F8: POST /scan now returns 202 + {scan_id} immediately. This hook starts a
// 3-second polling loop against GET /scans/{scan_id} and fires onScanStarted
// only when status === 'success' (not 3s after dispatch as in the old shape).
//
// AbortController lifecycle:
//   - Each GET /scans/{scan_id} poll creates its own AbortController stored
//     in pollControllerRef.
//   - stopPolling() aborts the active controller AND clears the interval -
//     both MUST run on every stop path (success, failure, unmount).
//   - AbortError is swallowed silently in the catch block (debug log only).
//   - The unmount cleanup effect calls stopPolling() which covers both abort
//     and clearInterval in one call.
//
// Leak prevention (feedback-frontend-no-leak-patterns.md):
// - The polling interval is stored in a ref and cleared in the useEffect
//   cleanup so tab navigation never leaves a setInterval running.
// - No localStorage. The poll is the source of truth.
// - No global window.X, no eval, no dangerouslySetInnerHTML.

import { useCallback, useEffect, useRef, useState } from 'react';
import { scanApi, ApiError } from '../services/api';

export type SnackbarState = {
  open: boolean;
  message: string;
  severity: 'success' | 'error' | 'info' | 'warning';
};

/** Minimal progress shape surfaced to callers and the AppBar chip. */
export type ScanProgressState = {
  done: number;
  total: number;
  percent: number;
};

/** Optional scope for handleScan. */
export interface StartScanOptions {
  /** Scan only these switches. Missing or empty = all active switches. */
  switchIds?: number[];
}

export interface UseStartScanResult {
  /** True while a scan is in-flight (pending/running). */
  scanning: boolean;
  /** The active scan_id, null when idle. */
  scanId: number | null;
  /** Live progress counters, null when no scan is running. */
  progress: ScanProgressState | null;
  /**
   * Start a scan of all active switches, or of options.switchIds only.
   * Handles 409 (existing scan) gracefully by joining that scan.
   */
  handleScan: (options?: StartScanOptions) => Promise<void>;
  snackbar: SnackbarState;
  closeSnackbar: () => void;
}

/**
 * useStartScan
 *
 * Manages the full async scan flow:
 * 1. POST /scan -> 202 {scan_id}. Shows info snackbar. handleScan({switchIds})
 *    sends {switch_ids} to scan only those switches; the progress chip and
 *    the polling are the same as for a full scan.
 *    409 -> joins the existing scan, shows info snackbar with existing id.
 * 2. Polls GET /scans/{scan_id} every 3 seconds, updating progress.
 * 3. On success: fires onScanStarted() so callers can refetch their lists,
 *    shows success snackbar, stops polling.
 * 4. On failure: shows error snackbar, stops polling.
 *
 * The polling interval and AbortController are always cleaned up on unmount
 * (no leak). AbortError from cancelled fetches is swallowed silently.
 *
 * @param onScanStarted - Optional callback fired when the scan reaches
 *   'success'. Use this to refetch device/switch lists. This replaces the
 *   old 3-second post-dispatch timeout from Batch 2.2.
 */
export function useStartScan(onScanStarted?: () => void): UseStartScanResult {
  const [scanning, setScanning] = useState(false);
  const [scanId, setScanId] = useState<number | null>(null);
  const [progress, setProgress] = useState<ScanProgressState | null>(null);
  const [snackbar, setSnackbar] = useState<SnackbarState>({
    open: false,
    message: '',
    severity: 'info',
  });

  // Stable ref so the polling callback always sees the latest callback without
  // being listed as a dependency (callers usually pass an inline arrow).
  const onScanStartedRef = useRef(onScanStarted);
  useEffect(() => {
    onScanStartedRef.current = onScanStarted;
  }, [onScanStarted]);

  // Store the interval handle so cleanup can always find it.
  const intervalRef = useRef<ReturnType<typeof setInterval> | null>(null);
  // Store the active scanId in a ref so the polling callback can read it
  // without capturing a stale closure.
  const activeScanIdRef = useRef<number | null>(null);
  // AbortController for the currently in-flight GET /scans/{id} request.
  const pollControllerRef = useRef<AbortController | null>(null);

  const stopPolling = useCallback(() => {
    // Abort the in-flight scan-status fetch (if any) and clear the interval.
    if (pollControllerRef.current) {
      pollControllerRef.current.abort();
      pollControllerRef.current = null;
    }
    if (intervalRef.current !== null) {
      clearInterval(intervalRef.current);
      intervalRef.current = null;
    }
  }, []);

  // Cleanup on unmount: stopPolling covers both abort and clearInterval.
  useEffect(() => {
    return () => {
      stopPolling();
      activeScanIdRef.current = null;
    };
  }, [stopPolling]);

  const startPolling = useCallback(
    (id: number) => {
      // Guard against double-starting.
      stopPolling();
      activeScanIdRef.current = id;

      intervalRef.current = setInterval(async () => {
        // Safety: if the ref was cleared (e.g. unmount race), bail out.
        if (activeScanIdRef.current === null) {
          stopPolling();
          return;
        }

        // Create a new AbortController for this poll tick.
        if (pollControllerRef.current) {
          pollControllerRef.current.abort();
        }
        const controller = new AbortController();
        pollControllerRef.current = controller;

        try {
          const data = await scanApi.getStatus(id, controller.signal);

          // If aborted while awaiting, discard result.
          if (controller.signal.aborted) return;

          setProgress({
            done: data.switches_done,
            total: data.switches_total,
            percent: data.percent,
          });

          if (data.status === 'success') {
            stopPolling();
            activeScanIdRef.current = null;
            setScanId(null);
            setScanning(false);
            setProgress(null);
            // A success with an error_message: some switches failed.
            setSnackbar(
              data.error_message
                ? {
                    open: true,
                    message: `Scan complete: ${data.device_count ?? 0} devices found. ${data.error_message}`,
                    severity: 'warning',
                  }
                : {
                    open: true,
                    message: `Scan complete: ${data.device_count ?? 0} devices found.`,
                    severity: 'success',
                  },
            );
            onScanStartedRef.current?.();
          } else if (data.status === 'failure') {
            stopPolling();
            activeScanIdRef.current = null;
            setScanId(null);
            setScanning(false);
            setProgress(null);
            setSnackbar({
              open: true,
              message: `Scan failed: ${data.error_message ?? 'unknown error'}`,
              severity: 'error',
            });
          }
          // 'pending' and 'running' just update progress - keep polling.
        } catch (err) {
          // Swallow AbortError silently - expected on cleanup / next-tick;
          // not even noisy enough for a debug log.
          if (err instanceof DOMException && (err as DOMException).name === 'AbortError') {
            return;
          }
          // Network hiccup during polling - keep retrying; do not stop.
        }
      }, 3000);
    },
    [stopPolling]
  );

  const handleScan = useCallback(async (options?: StartScanOptions) => {
    // Pages pass handleScan straight to onClick, so options can be a click
    // event: use switchIds only when it really is a non-empty array.
    const switchIds =
      Array.isArray(options?.switchIds) && options.switchIds.length > 0
        ? options.switchIds
        : undefined;
    // Keep "Scan started" at the front of the message for every scope: it is
    // the phrase users (and the golden-path E2E) look for.
    const scope = switchIds
      ? switchIds.length === 1
        ? ' for 1 switch'
        : ` for ${switchIds.length} switches`
      : '';
    try {
      setScanning(true);
      setSnackbar({
        open: true,
        message: switchIds ? `Starting a scan${scope}...` : 'Starting network scan...',
        severity: 'info',
      });

      const queued = switchIds ? await scanApi.start(switchIds) : await scanApi.start();

      setScanId(queued.scan_id);
      setSnackbar({
        open: true,
        message: `Scan started${scope} (scan #${queued.scan_id}).`,
        severity: 'info',
      });
      startPolling(queued.scan_id);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        // A scan is already running. Extract the existing scan_id from the
        // response body (ApiError.data carries the parsed JSON).
        const body = err.data as { detail?: string; scan_id?: number } | null;
        const existingId = body?.scan_id ?? null;
        if (existingId !== null) {
          setScanId(existingId);
          setSnackbar({
            open: true,
            message: switchIds
              ? `A scan is already in progress (scan #${existingId}). It may not include ${switchIds.length === 1 ? 'this switch' : 'these switches'}; scan again when it ends.`
              : `A scan is already in progress (scan #${existingId}).`,
            severity: 'info',
          });
          // Join the existing scan so the user sees live progress.
          startPolling(existingId);
        } else {
          // 409 but no scan_id in body - treat as generic conflict.
          setScanning(false);
          setSnackbar({
            open: true,
            message: err.message || 'A scan is already in progress.',
            severity: 'info',
          });
        }
      } else {
        setScanning(false);
        setSnackbar({
          open: true,
          message: err instanceof Error ? err.message : 'Failed to start scan',
          severity: 'error',
        });
      }
    }
  }, [startPolling]);

  const closeSnackbar = useCallback(() => {
    setSnackbar((prev) => ({ ...prev, open: false }));
  }, []);

  return { scanning, scanId, progress, handleScan, snackbar, closeSnackbar };
}
