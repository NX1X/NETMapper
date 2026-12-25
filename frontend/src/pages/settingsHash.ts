// settingsHash.ts - extracted from Settings.tsx so the hash-routing map can
// be imported statically (eagerly) without pulling the full Settings chunk
// into the initial bundle. Settings.tsx is lazy-loaded; this tiny module is
// the only thing App.tsx needs at startup for hash routing.

/** Valid sub-tab identifiers for the unified Settings page. */
export type SettingsTab =
  | 'general'
  | 'organization'
  | 'schedules'
  | 'alerting'
  | 'logs'
  | 'dhcp-sources'
  | 'ai'
  | 'telemetry'
  | 'advanced'
  | 'updates'
  | 'admin'
  | 'help'
  | 'about';

/** Hash values App.tsx accepts that map to a Settings sub-tab. */
export const SETTINGS_HASH_MAP: Record<string, SettingsTab> = {
  'settings': 'general',
  'organization': 'organization',
  'schedules': 'schedules',
  'alerting-settings': 'alerting',
  'log-settings': 'logs',
  'dhcp-sources': 'dhcp-sources',
  'ai-settings': 'ai',
  'telemetry-settings': 'telemetry',
  'advanced-settings': 'advanced',
  'updates': 'updates',
  'admin': 'admin',
  'help': 'help',
};
