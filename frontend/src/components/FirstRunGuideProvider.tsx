// FirstRunGuideProvider - state of the first-run guide for the signed-in user.
//
// - Step data comes from bootstrapApi.getStatus (switches, scan history,
//   schedules, notification channels). It reloads on mount, when the dialog
//   opens and when a scan finishes.
// - Per-user state is a server-side view preference (kind
//   `first_run_guide`, GET/PUT /me/preferences/{kind}): `dismissed` and
//   `viewedResults`. No secrets are stored.
// - "Don't show again" also calls POST /me/welcome-seen, the flag App.tsx
//   reads to open the guide once after the first login.
// - Opening Devices or Topology after a scan completes the "look at the
//   results" step.
//
// App.tsx owns `open` (it also blocks the page tours while the dialog is
// open) and renders this provider inside the PermissionsProvider and the
// ScanActionContext provider.

import React, { useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { bootstrapApi, welcomeApi } from '../services/api';
import type { BootstrapStatus } from '../types';
import { usePreference } from '../hooks/usePreference';
import { usePermissions } from '../hooks/usePermissions';
import { ScanActionContext } from '../contexts/scanActionContextValue';
import {
  FirstRunGuideContext,
  type FirstRunGuideState,
} from '../contexts/firstRunGuideContextValue';
import { buildFirstRunSteps, firstRunProgress } from './firstRunSteps';
import { FirstRunGuide } from './FirstRunGuide';

/** Preference kind on the server (one row per user). */
const FIRST_RUN_GUIDE_PREF_KIND = 'first_run_guide';

interface GuidePreference {
  dismissed: boolean;
  viewedResults: boolean;
}

const DEFAULT_PREF: GuidePreference = { dismissed: false, viewedResults: false };

/** Pages that complete the "look at Devices and Topology" step. */
const RESULT_PAGES = new Set(['devices', 'topology']);

export interface FirstRunGuideProviderProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The current hash page, to notice a visit to Devices or Topology. */
  currentPage: string;
  children: React.ReactNode;
}

export const FirstRunGuideProvider: React.FC<FirstRunGuideProviderProps> = ({
  open,
  onOpenChange,
  currentPage,
  children,
}) => {
  const { can } = usePermissions();
  const scan = useContext(ScanActionContext);
  const { value: pref, setValue: setPref, loading: prefLoading } =
    usePreference<GuidePreference>(FIRST_RUN_GUIDE_PREF_KIND, DEFAULT_PREF);
  const [status, setStatus] = useState<BootstrapStatus | null>(null);

  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const refresh = useCallback(() => {
    bootstrapApi
      .getStatus()
      .then((s) => {
        if (mountedRef.current) setStatus(s);
      })
      .catch(() => {
        // Non-fatal: the guide still renders, steps show as not done.
      });
  }, []);

  // Load on mount and each time the dialog opens.
  useEffect(() => {
    refresh();
  }, [refresh]);
  useEffect(() => {
    if (open) refresh();
  }, [open, refresh]);

  // Reload when a scan finishes (scanning goes from true to false).
  const scanning = scan?.scanning ?? false;
  const wasScanning = useRef(scanning);
  useEffect(() => {
    if (wasScanning.current && !scanning) refresh();
    wasScanning.current = scanning;
  }, [scanning, refresh]);

  // The stored value is opaque JSON: read only the two known booleans.
  const safePref = useMemo<GuidePreference>(
    () => ({
      dismissed: Boolean(pref?.dismissed),
      viewedResults: Boolean(pref?.viewedResults),
    }),
    [pref],
  );

  // A visit to Devices or Topology after a scan completes step 3.
  useEffect(() => {
    if (prefLoading || safePref.viewedResults || !status?.has_scan) return;
    if (RESULT_PAGES.has(currentPage)) {
      void setPref({ ...safePref, viewedResults: true });
    }
  }, [currentPage, prefLoading, safePref, status?.has_scan, setPref]);

  const dismiss = useCallback(() => {
    void setPref({ ...safePref, dismissed: true });
    welcomeApi.markSeen().catch(() => {
      // Non-fatal: the guide may open once more at the next login.
    });
  }, [safePref, setPref]);

  const restore = useCallback(() => {
    void setPref({ ...safePref, dismissed: false });
  }, [safePref, setPref]);

  const steps = useMemo(
    () => buildFirstRunSteps({ status, viewedResults: safePref.viewedResults }, can),
    [status, safePref.viewedResults, can],
  );
  const progress = useMemo(() => firstRunProgress(steps), [steps]);

  const value: FirstRunGuideState = useMemo(
    () => ({
      steps,
      progress,
      status,
      dismissed: safePref.dismissed,
      open: () => onOpenChange(true),
      dismiss,
      refresh,
    }),
    [steps, progress, status, safePref.dismissed, onOpenChange, dismiss, refresh],
  );

  const canStartScan = Boolean(scan) && !scanning && can('scan:trigger');

  return (
    <FirstRunGuideContext.Provider value={value}>
      {children}
      <FirstRunGuide
        open={open}
        onClose={() => onOpenChange(false)}
        steps={steps}
        progress={progress}
        dismissed={safePref.dismissed}
        onDismiss={dismiss}
        onRestore={restore}
        onStartScan={canStartScan ? scan?.startScan : undefined}
      />
    </FirstRunGuideContext.Provider>
  );
};
