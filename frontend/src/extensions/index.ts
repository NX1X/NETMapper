// Single import point for UI extensions. `@netmapper/extension-ui` resolves to
// src/extension-ui/index.tsx when a build adds one, else to
// ./extension-ui-stub.ts (see vite.config.ts, vitest.config.ts and
// tsconfig.app.json).
//
// The build decides which UI parts exist. The server decides which of them are
// on: only the parts whose id is in `GET /extensions` are returned. While that
// request is pending, or after it fails, nothing is returned (fail closed).
import { useEffect, useMemo, useSyncExternalStore } from 'react';
import manifests from '@netmapper/extension-ui';
import { extensionApi } from '../services/api';
import type { ExtensionUiManifest } from './types';

export type ExtensionsStatus = 'pending' | 'ready' | 'error';

/** The UI parts of all enabled extensions, merged. */
export interface MergedExtensions extends Omit<ExtensionUiManifest, 'id' | 'features'> {
  status: ExtensionsStatus;
  /** True when an enabled extension ships the named UI feature. */
  hasFeature: (name: string) => boolean;
}

function merge(status: ExtensionsStatus, enabledIds: ReadonlySet<string>): MergedExtensions {
  const on = manifests.filter((m) => enabledIds.has(m.id));
  const features = new Set(on.flatMap((m) => m.features));
  return {
    status,
    hasFeature: (name) => features.has(name),
    pages: on.flatMap((m) => m.pages),
    navItems: on.flatMap((m) => m.navItems),
    settingsTabs: on.flatMap((m) => m.settingsTabs),
    headerWidgets: on.flatMap((m) => m.headerWidgets),
    // Ascending priority: the lowest number is the outermost gate.
    gates: on.flatMap((m) => m.gates).sort((a, b) => a.priority - b.priority),
    commands: on.flatMap((m) => m.commands),
    aboutRows: on.flatMap((m) => m.aboutRows),
    aboutDialogSections: on.flatMap((m) => m.aboutDialogSections),
  };
}

// One request per signed-in session, shared by every hook instance.
interface State {
  status: ExtensionsStatus;
  ids: ReadonlySet<string>;
}

const initialState: State = { status: 'pending', ids: new Set() };
let state = initialState;
let requested = false;
// A reset bumps this, so a late answer of the old session is dropped.
let session = 0;
const listeners = new Set<() => void>();

function setState(next: State) {
  state = next;
  listeners.forEach((listener) => listener());
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

const getState = () => state;

function load() {
  if (requested) return;
  requested = true;
  void fetchEnabled();
}

function fetchEnabled(): Promise<void> {
  const mine = session;
  return Promise.resolve()
    .then(() => extensionApi.getEnabledExtensions())
    .then((body) => {
      const ids = new Set(body.extensions.map((e) => e.id));
      if (mine === session) setState({ status: 'ready', ids });
    })
    .catch((err: unknown) => {
      console.error('useExtensions: GET /extensions failed:', err);
      if (mine === session) setState({ status: 'error', ids: new Set() });
    });
}

/**
 * Ask GET /extensions again, for example after an admin turned one on or off.
 * The current answer stays until the new one arrives, so nothing flickers.
 * A failed request hides all extension UI (fail closed).
 */
export function refreshExtensions(): Promise<void> {
  // Drop a late answer of an earlier request.
  session += 1;
  requested = true;
  return fetchEnabled();
}

/** Forget the answer. The next signed-in session asks again. */
export function resetExtensions() {
  session += 1;
  requested = false;
  setState(initialState);
}

/**
 * The UI parts of the enabled extensions.
 *
 * Pass `signedIn: false` while there is no usable session: the hook then sends
 * no request and forgets the answer of the previous session.
 */
export function useExtensions(signedIn = true): MergedExtensions {
  const current = useSyncExternalStore(subscribe, getState);
  useEffect(() => {
    if (signedIn) load();
    else resetExtensions();
  }, [signedIn]);
  return useMemo(() => merge(current.status, current.ids), [current]);
}

export type {
  AboutDialogSectionProps,
  ExtensionCommand,
  ExtensionContext,
  ExtensionGate,
  ExtensionNavItem,
  ExtensionPage,
  ExtensionSettingsTab,
  ExtensionUiManifest,
} from './types';
