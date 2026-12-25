// Alert rule types the backend evaluator fires (backend/netmapper/alert_rules.py,
// SUPPORTED_ALERT_TYPES; also served by GET /alert-rule-types). Keep both in step.
// The rule API also returns `supported` per rule; the UI prefers that value and
// uses this list only as a fallback and for the type select.

export interface AlertRuleTypeOption {
  type: string;
  label: string;
  description: string;
}

export const SUPPORTED_ALERT_RULE_TYPES: AlertRuleTypeOption[] = [
  { type: 'device.new', label: 'New device', description: 'A device is seen for the first time.' },
  {
    type: 'device.offline',
    label: 'Device offline',
    description: 'A known device is no longer seen on any switch.',
  },
  {
    type: 'device.online',
    label: 'Device back online',
    description: 'A device that was offline is seen again.',
  },
  {
    type: 'device.moved',
    label: 'Device moved to another switch',
    description: 'A device is seen on a different switch.',
  },
  {
    type: 'device.moved_port',
    label: 'Device moved to another port',
    description: 'A device is seen on a different port of the same switch.',
  },
  {
    type: 'device.ip_changed',
    label: 'Device IP address changed',
    description: 'A device is seen with a different IP address.',
  },
  {
    type: 'scan.failed',
    label: 'Scan failed',
    description: 'A scan failed for every switch, or stopped with an error.',
  },
  {
    type: 'switch.unreachable',
    label: 'Switch unreachable',
    description: 'NETMapper could not connect to a switch (timeout, refused or failed login).',
  },
  {
    type: 'credential.decrypt_failed',
    label: 'Stored credentials do not decrypt',
    description: 'A scan stopped because a stored switch secret could not be decrypted.',
  },
  {
    type: 'arp.growth',
    label: 'ARP table growth',
    description:
      'The ARP table grew by more than N% compared with the previous successful scan of the same switches.',
  },
];

// Other names the backend accepts for the same types.
const EXTRA_ALIASES: Record<string, string> = {
  new_device: 'device.new',
  device_back_online: 'device.online',
  mac_moved: 'device.moved',
  mac_moved_switch: 'device.moved',
  device_moved_switch: 'device.moved',
  mac_moved_port: 'device.moved_port',
  ip_changed: 'device.ip_changed',
  scan_failure: 'scan.failed',
  decrypt_failed: 'credential.decrypt_failed',
  arp_table_growth: 'arp.growth',
};

/** The canonical type for an alert type or alias, or null if not supported. */
export const canonicalAlertType = (alertType: string | null | undefined): string | null => {
  const key = (alertType ?? '').trim().toLowerCase().replace(/-/g, '_');
  for (const opt of SUPPORTED_ALERT_RULE_TYPES) {
    if (key === opt.type || key === opt.type.replace('.', '_')) return opt.type;
  }
  return EXTRA_ALIASES[key] ?? null;
};

/** True when the rule can fire. Prefers the backend's `supported` flag. */
export const isRuleSupported = (rule: { alert_type: string; supported?: boolean }): boolean =>
  typeof rule.supported === 'boolean' ? rule.supported : canonicalAlertType(rule.alert_type) !== null;

/** Label for a type, or the raw value when it is not supported. */
export const alertTypeLabel = (alertType: string): string => {
  const canonical = canonicalAlertType(alertType);
  return SUPPORTED_ALERT_RULE_TYPES.find((o) => o.type === canonical)?.label ?? alertType;
};

export const UNSUPPORTED_RULE_NOTE = 'This rule never fires: type not supported';
