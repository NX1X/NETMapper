// Single import point for edition extensions. `@netmapper/pro` resolves to
// src/pro/index.tsx when an edition module is present, else to ./pro-stub.ts
// (see vite.config.ts, vitest.config.ts and tsconfig.app.json).
import manifest from '@netmapper/pro';
import type { EditionManifest } from './types';

export const extensions: EditionManifest = manifest;

/** True when the active edition ships the named UI feature. */
export const hasFeature = (name: string): boolean => manifest.features.includes(name);

export const extensionPageIds: string[] = manifest.pages.map((p) => p.id);

export const sortedGates = [...manifest.gates].sort((a, b) => a.priority - b.priority);

export type {
  AboutDialogSectionProps,
  EditionManifest,
  ExtensionCommand,
  ExtensionContext,
  ExtensionGate,
  ExtensionNavItem,
  ExtensionPage,
  ExtensionSettingsTab,
} from './types';
