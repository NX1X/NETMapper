// Per-switch SSH profile helpers. Mirrors backend netmapper/ssh_profiles.py.

import type { GlobalSshProfile, SshProfile } from '../types';

export const SSH_PORT = 22;
export const TELNET_PORT = 23;

/**
 * NETMapper device types with a netmiko Telnet driver. Keep in step with
 * TELNET_DEVICE_TYPES in backend/netmapper/ssh_profiles.py; the server
 * answers 422 for any other type.
 */
export const TELNET_DEVICE_TYPES: ReadonlySet<string> = new Set([
  'hp_comware',
  'hp_procurve',
  'aruba_aos',
  'cisco_ios',
  'cisco_nxos',
  'juniper_junos',
  'extreme_exos',
]);

/**
 * NETMapper device types the legacy (asyncssh) adapter supports. Keep in
 * step with LEGACY_DEVICE_TYPES in backend/netmapper/ssh_profiles.py; the
 * server answers 422 for any other type.
 */
export const LEGACY_DEVICE_TYPES: ReadonlySet<string> = new Set([
  'hp_procurve',
  'aruba_aos',
  'hp_comware',
  'cisco_ios',
  'extreme_exos',
  'juniper_junos',
]);

export function supportsTelnet(deviceType: string | null | undefined): boolean {
  return !!deviceType && TELNET_DEVICE_TYPES.has(deviceType);
}

export function supportsLegacy(deviceType: string | null | undefined): boolean {
  return !!deviceType && LEGACY_DEVICE_TYPES.has(deviceType);
}

const PROFILE_NAMES: Record<Exclude<SshProfile, 'default'>, string> = {
  strict: 'strict',
  compat: 'compat',
  legacy: 'legacy',
  telnet: 'Telnet',
};

/** "Default (strict)": the label of the default option. */
export function defaultProfileLabel(globalDefault: GlobalSshProfile): string {
  return `Default (${PROFILE_NAMES[globalDefault]})`;
}

export const SSH_PROFILE_OPTIONS: ReadonlyArray<{
  value: SshProfile;
  label: string;
  help: string;
}> = [
  {
    value: 'default',
    label: 'Default',
    help: 'Follows the default SSH profile an admin sets for all switches.',
  },
  {
    value: 'strict',
    label: 'Strict (recommended)',
    help: 'Modern ciphers and MACs only (no CBC, MD5 or SHA1 MACs).',
  },
  {
    value: 'compat',
    label: 'Compat',
    help: 'For older switches that only offer CBC ciphers or SHA1 MACs.',
  },
  {
    value: 'legacy',
    label: 'Legacy',
    help: 'For very old switches that need SHA-1 key exchange, ssh-rsa (SHA-1) or DSA host keys.',
  },
  {
    value: 'telnet',
    label: 'Telnet',
    help: 'Sends the password and all data in clear text. Use only on an isolated management network.',
  },
];

/**
 * The profile a scan uses: the switch's own value, or the global default
 * for "default". A global legacy is compat for a vendor without legacy
 * support (same rule as the server).
 */
export function effectiveProfile(
  profile: SshProfile | null | undefined,
  globalDefault: GlobalSshProfile,
  deviceType: string | null | undefined,
): Exclude<SshProfile, 'default'> {
  if (profile && profile !== 'default') return profile;
  if (globalDefault === 'legacy' && !supportsLegacy(deviceType)) return 'compat';
  return globalDefault;
}

/** Port to show after a profile change: 22 and 23 follow the protocol. */
export function portForProfileChange(
  port: number | undefined,
  from: SshProfile,
  to: SshProfile,
): number | undefined {
  if (to === 'telnet' && from !== 'telnet' && (port === undefined || port === SSH_PORT)) {
    return TELNET_PORT;
  }
  if (from === 'telnet' && to !== 'telnet' && port === TELNET_PORT) {
    return SSH_PORT;
  }
  return port;
}
