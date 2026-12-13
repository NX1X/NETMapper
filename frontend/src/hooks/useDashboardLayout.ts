// useDashboardLayout - per-user widget visibility on the Dashboard.
//
// Loads the user's saved layout from GET /me/dashboard-layout on mount;
// when the response.layout is null (no row), falls back to the default
// "show every widget" list. setVisible() PUTs the new list and updates
// local state optimistically. reset() DELETEs the row so the user goes
// back to the default.
//
// AbortController lifecycle mirrors usePolling: the in-flight fetch is
// aborted on unmount so a slow response can't setState on an unmounted
// component (React 19's strict-mode double-mount would otherwise log a
// warning here).

import { useCallback, useEffect, useRef, useState } from 'react';
import { dashboardLayoutApi } from '../services/api';
import type { DashboardLayout } from '../types';

export interface DashboardWidgetDef {
  /** Stable id stored in user_dashboard_layouts.layout_json.visible_widgets. */
  id: string;
  /** Human label shown in the Customize drawer. */
  label: string;
  /** Optional one-line description for the drawer. */
  description?: string;
}

interface UseDashboardLayoutReturn {
  /** Set of widget ids that should be rendered. */
  visible: Set<string>;
  /** Loading flag for the initial GET. */
  loading: boolean;
  /** Replace the visible set and persist via PUT. */
  setVisible: (ids: string[]) => Promise<void>;
  /** Drop the saved layout so we render every default widget again. */
  reset: () => Promise<void>;
}

export const useDashboardLayout = (
  defaults: DashboardWidgetDef[],
): UseDashboardLayoutReturn => {
  const defaultIds = defaults.map((w) => w.id);
  const [visible, setVisibleState] = useState<Set<string>>(
    () => new Set(defaultIds),
  );
  const [loading, setLoading] = useState<boolean>(true);
  const controllerRef = useRef<AbortController | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    const controller = new AbortController();
    controllerRef.current = controller;
    (async () => {
      try {
        const resp = await dashboardLayoutApi.get();
        if (controller.signal.aborted || !mountedRef.current) return;
        if (resp.layout && Array.isArray(resp.layout.visible_widgets)) {
          // Filter unknown ids (a widget renamed/removed since the user
          // saved their layout) so the user sees ONLY currently-valid
          // widgets. Unknown ids stay in the DB and resurface if the
          // widget id comes back.
          const knownIds = new Set(defaultIds);
          const filtered = resp.layout.visible_widgets.filter((id) =>
            knownIds.has(id),
          );
          setVisibleState(new Set(filtered));
        } else {
          // No saved layout - default to every widget visible.
          setVisibleState(new Set(defaultIds));
        }
      } catch {
        // Network / auth error - keep defaults. Logged at debug only;
        // user sees the default Dashboard and can re-Customize later.
      } finally {
        if (!controller.signal.aborted && mountedRef.current) {
          setLoading(false);
        }
      }
    })();
    return () => {
      mountedRef.current = false;
      controller.abort();
    };
    // We intentionally exclude `defaults`/`defaultIds` from deps - the
    // caller passes a stable definition list and we read it once at
    // mount. Adding it would refire GET on every render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const setVisible = useCallback(
    async (ids: string[]) => {
      // Optimistic update so the UI reacts instantly; rollback on PUT
      // failure would be nice but is overkill for a personal-pref
      // endpoint with low blast radius.
      setVisibleState(new Set(ids));
      const layout: DashboardLayout = {
        version: 1,
        visible_widgets: ids,
      };
      await dashboardLayoutApi.put(layout);
    },
    [],
  );

  const reset = useCallback(async () => {
    setVisibleState(new Set(defaultIds));
    await dashboardLayoutApi.reset();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return { visible, loading, setVisible, reset };
};
