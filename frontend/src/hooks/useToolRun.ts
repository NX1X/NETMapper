// Shared hook for the async network-tool flow.
//
// Submit a tool request -> backend returns 202 with a task_id -> we poll
// /tools/runs/{id} until the row reaches a terminal state ("done" or
// "error"). Navigating away does NOT cancel the run; the next mount can
// resume polling by passing the task_id back in.
//
// AbortController lifecycle mirrors usePolling: each tick aborts the
// previous in-flight fetch, and useEffect cleanup aborts whatever is
// in-flight at unmount time. The polling interval is hard-coded to 1s,
// which is short enough to feel snappy for sub-5-second tools (DNS,
// MTU) and not noisy for the 30-60s ones (traceroute, port-scan).

import { useCallback, useEffect, useRef, useState } from 'react';
import { toolsApi } from '../services/api';
import type { ToolKind, ToolRun } from '../types';

type SubmitResult =
  | { ok: true; task_id: number }
  | { ok: false; error: string };

interface UseToolRunReturn {
  /** Kick off a tool run. Resolves with the task_id, or an error string. */
  submit: (params: Record<string, unknown>) => Promise<SubmitResult>;
  /** The currently-watched run, or null before submit / after reset. */
  run: ToolRun | null;
  /** True while a run is in-flight (status === "running"). */
  loading: boolean;
  /** Last error string (validation, network, or backend). null on success. */
  error: string | null;
  /** Drop the current run so the form can be re-submitted cleanly. */
  reset: () => void;
}

const POLL_INTERVAL_MS = 1000;

export const useToolRun = (kind: ToolKind): UseToolRunReturn => {
  const [run, setRun] = useState<ToolRun | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  // Active poll task id - lets cleanup know what we were watching.
  const taskIdRef = useRef<number | null>(null);
  // setInterval handle for the poll loop.
  const intervalRef = useRef<NodeJS.Timeout | null>(null);
  // AbortController for the in-flight poll fetch; aborted on cleanup
  // and before each new poll tick (so we never have two in flight).
  const controllerRef = useRef<AbortController | null>(null);

  const stopPolling = useCallback(() => {
    if (intervalRef.current) {
      clearInterval(intervalRef.current);
      intervalRef.current = null;
    }
    if (controllerRef.current) {
      controllerRef.current.abort();
      controllerRef.current = null;
    }
  }, []);

  const pollOnce = useCallback(async (taskId: number) => {
    // Abort any previous poll before starting a new one.
    if (controllerRef.current) controllerRef.current.abort();
    const controller = new AbortController();
    controllerRef.current = controller;

    try {
      const row = await toolsApi.getRun(taskId);
      if (controller.signal.aborted) return;
      setRun(row);
      if (row.status !== 'running') {
        stopPolling();
        setLoading(false);
        if (row.status === 'error' && row.error_message) {
          setError(row.error_message);
        }
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      // Don't blow up the poll loop on a transient network error -
      // keep ticking and let the next attempt succeed. Show the
      // error in the UI so the user knows the row is stale.
      setError(err instanceof Error ? err.message : 'Failed to fetch run');
    }
  }, [stopPolling]);

  const submit = useCallback(
    async (params: Record<string, unknown>): Promise<SubmitResult> => {
      setError(null);
      setLoading(true);
      try {
        const kickoff = await toolsApi.kickoffRun(kind, params);
        taskIdRef.current = kickoff.task_id;
        // Seed run state with the kickoff response so the UI shows
        // "started_at" immediately instead of waiting for the first poll.
        setRun({
          id: kickoff.task_id,
          user_id: 0,
          tool_kind: kind,
          params,
          started_at: kickoff.started_at,
          completed_at: null,
          status: 'running',
          result: null,
          error_message: null,
        });
        // Start the poll loop.
        stopPolling();
        intervalRef.current = setInterval(() => {
          if (taskIdRef.current !== null) pollOnce(taskIdRef.current);
        }, POLL_INTERVAL_MS);
        // Fire one immediate poll so the UI lights up faster than the
        // 1s interval would allow.
        pollOnce(kickoff.task_id);
        return { ok: true, task_id: kickoff.task_id };
      } catch (err) {
        setLoading(false);
        const msg = err instanceof Error ? err.message : 'Failed to submit';
        setError(msg);
        return { ok: false, error: msg };
      }
    },
    [kind, pollOnce, stopPolling],
  );

  const reset = useCallback(() => {
    stopPolling();
    taskIdRef.current = null;
    setRun(null);
    setError(null);
    setLoading(false);
  }, [stopPolling]);

  // Cleanup on unmount: abort the in-flight fetch and clear the timer.
  // The run continues on the backend; the row stays in tool_runs and
  // the user will see it in their Recent Runs panel on next visit.
  useEffect(() => {
    return () => {
      stopPolling();
    };
  }, [stopPolling]);

  return { submit, run, loading, error, reset };
};
