// UI extension contract.
//
// NETMapper Core ships with an empty list (see ./extension-ui-stub.ts). An
// extension build drops a module at src/extension-ui/index.tsx whose default
// export is an ExtensionUiManifest[]; the `@netmapper/extension-ui` alias then
// resolves to it instead of the stub. Core code never imports from
// src/extension-ui directly - it only reads the merged lists of the
// useExtensions() hook in ./index.ts.
import type { ComponentType, ReactNode } from 'react';

/** Runtime context handed to every extension point. */
export interface ExtensionContext {
  username: string;
  userRole: string;
  currentPage: string;
  navigate: (page: string) => void;
  /** Re-runs the post-login bootstrap (user, org profile, pending docs). */
  reload: () => void | Promise<void>;
}

/** A hash-routed page (#/<id>). */
export interface ExtensionPage {
  id: string;
  /** AppBar heading. */
  title: string;
  render: (ctx: ExtensionContext) => ReactNode;
}

/** A sidebar entry. `value` must be the id of a registered page. */
export interface ExtensionNavItem {
  text: string;
  icon: ReactNode;
  value: string;
  tooltip: string;
}

/** A Settings tab. Mirrors Settings.tsx TabDef; `value` is a free string. */
export interface ExtensionSettingsTab {
  value: string;
  label: string;
  adminOnly: boolean;
  section: 'Operational' | 'Data' | 'Integrations' | 'Admin' | 'Resources';
  keywords: string;
  render: (userRole?: string) => ReactNode;
}

/** A command palette entry. */
export interface ExtensionCommand {
  id: string;
  label: string;
  icon?: ReactNode;
  keywords?: string[];
  adminOnly?: boolean;
  run: (ctx: ExtensionContext) => void;
}

/**
 * A gate wraps the authenticated shell. It renders `children` to let the app
 * through, or anything else to block it. Gates nest in ascending `priority`
 * order, so the lowest number is outermost and decides first.
 */
export interface ExtensionGate {
  id: string;
  priority: number;
  Gate: ComponentType<{ ctx: ExtensionContext; children: ReactNode }>;
}

export interface AboutDialogSectionProps {
  /** Closes the About dialog. */
  close: () => void;
  /** Absent when the dialog is mounted outside the routed shell. */
  navigate?: (page: string) => void;
}

/** The UI parts of one extension. */
export interface ExtensionUiManifest {
  /** Equal to the backend extension id (see GET /extensions). */
  id: string;
  /** UI feature flags. Mirrors the backend's GET /capabilities `features`. */
  features: string[];
  pages: ExtensionPage[];
  navItems: ExtensionNavItem[];
  settingsTabs: ExtensionSettingsTab[];
  /** Rendered in the AppBar, left of the user menu. */
  headerWidgets: ComponentType<{ ctx: ExtensionContext }>[];
  gates: ExtensionGate[];
  commands: ExtensionCommand[];
  /** Extra rows for Settings > About. */
  aboutRows: ComponentType[];
  /** Extra sections for the AppBar About dialog. */
  aboutDialogSections: ComponentType<AboutDialogSectionProps>[];
}
