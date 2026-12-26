// Per-switch SSH profile helpers. Mirrors backend netmapper/ssh_profiles.py.

import type { SshProfile } from '../types';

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

export function supportsTelnet(deviceType: string | null | undefined): boolean {
  return !!deviceType && TELNET_DEVICE_TYPES.has(deviceType);
}

export const SSH_PROFILE_OPTIONS: ReadonlyArray<{
  value: SshProfile;
  label: string;
  help: string;
}> = [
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
    value: 'telnet',
    label: 'Telnet',
    help: 'Sends the password and all data in clear text. Use only on an isolated management network.',
  },
];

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
