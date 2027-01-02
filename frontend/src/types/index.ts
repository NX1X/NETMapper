// API Types for NETMapper

// ---------------------------------------------------------------------------
// Persistent async network-tool runs.
// Mirrors backend/main.py ToolRunResponse + ToolRunKickoffResponse.
// ---------------------------------------------------------------------------

export type ToolKind = 'dns' | 'ping' | 'traceroute' | 'port_scan' | 'mtu';
export type ToolRunStatus = 'running' | 'done' | 'error';

export interface ToolRun {
  id: number;
  user_id: number;
  tool_kind: ToolKind;
  params: Record<string, unknown>;
  started_at: string;
  completed_at: string | null;
  status: ToolRunStatus;
  result: unknown | null;
  error_message: string | null;
}

export interface ToolRunKickoff {
  task_id: number;
  started_at: string;
  status: ToolRunStatus;
}

// ---------------------------------------------------------------------------
// Statistics tab. Mirrors backend /stats/* response shapes.
// ---------------------------------------------------------------------------

export interface StatsInventorySummary {
  total: number;
  active: number;
  inactive: number;
}

export interface StatsChurnDay {
  date: string;
  new: number;
  moved: number;
  ip_changed: number;
  offline: number;
  online: number;
}

export interface StatsInventory {
  summary: StatsInventorySummary;
  churn_by_day: StatsChurnDay[];
  top_vendors: Array<{ vendor: string; count: number }>;
  os_families: Array<{ os_family: string; count: number }>;
}

export interface StatsSwitchRow {
  id: number;
  name: string;
  is_active: boolean;
  last_scan: string | null;
  device_count: number;
  neighbor_count: number;
}

export interface StatsSwitches {
  switches: StatsSwitchRow[];
}

export interface StatsAlerts {
  alerts_by_day: Array<{ date: string; count: number }>;
  by_severity: Array<{ severity: string; count: number }>;
  by_type: Array<{ alert_type: string; count: number }>;
  mttr_seconds: number | null;
}

// ---------------------------------------------------------------------------
// Editable Dashboard layout.
// Mirrors backend DashboardLayoutPayload + DashboardLayoutResponse.
// ---------------------------------------------------------------------------

export interface DashboardLayout {
  version: number;
  visible_widgets: string[];
}

export interface DashboardLayoutResponse {
  layout: DashboardLayout | null;
  updated_at: string | null;
}

// ---------------------------------------------------------------------------
// DHCP sources (multi-provider). Mirrors backend
// DhcpSourceResponse + DhcpSourceCreate + DhcpSourceUpdate.
// ---------------------------------------------------------------------------

export type DhcpProviderKind = 'kea' | 'windows' | string;

export interface DhcpSource {
  id: number;
  name: string;
  kind: DhcpProviderKind;
  hostname: string;
  port: number | null;
  username: string | null;
  has_password: boolean;
  transport: string | null;
  extra: Record<string, unknown> | null;
  is_active: boolean;
  last_seen: string | null;
  last_error: string | null;
  /** Machine-readable reason of the last failure, e.g. "ssh_host_key_changed". */
  last_error_code?: string | null;
  /** True when the source connects over SSH (its host key is checked). */
  uses_ssh?: boolean;
  created_at: string;
  updated_at: string;
}

export interface DhcpSourceCreateInput {
  name: string;
  kind: DhcpProviderKind;
  hostname: string;
  port?: number | null;
  username?: string | null;
  password?: string | null;
  transport?: string | null;
  extra?: Record<string, unknown> | null;
  is_active?: boolean;
}

export interface DhcpSourceUpdateInput {
  name?: string;
  hostname?: string;
  port?: number | null;
  username?: string | null;
  password?: string | null;
  transport?: string | null;
  extra?: Record<string, unknown> | null;
  is_active?: boolean;
}

export interface DhcpSourceTestResult {
  ok: boolean;
  detail: string;
  /** Set when the test failed with a known reason, e.g. "ssh_host_key_changed". */
  code?: string | null;
}

// ---------------------------------------------------------------------------
// SSH host keys (one stored record per endpoint, host and port)
// ---------------------------------------------------------------------------

export type SshHostKeyStatus = 'none' | 'trusted' | 'changed' | 'unknown' | 'not_applicable';

/** A key the device presented that is not trusted yet. */
export interface SshHostKeyPending {
  key_type: string;
  fingerprint_sha256: string;
  reason: 'changed' | 'unknown';
  first_seen_at: string | null;
  last_seen_at: string | null;
  seen_count: number;
  public_key_openssh: string;
}

/** GET /switches/{id}/ssh-host-key, GET /ssh-host-keys and friends. */
export interface SshHostKey {
  /** Null when nothing is stored for the endpoint. */
  id: number | null;
  host: string;
  port: number;
  status: SshHostKeyStatus;
  key_type: string | null;
  fingerprint_sha256: string | null;
  public_key_openssh: string | null;
  trust_source: 'first_use' | 'admin' | 'import' | null;
  trusted_at: string | null;
  trusted_by: string | null;
  first_seen_at: string | null;
  last_seen_at: string | null;
  pending: SshHostKeyPending | null;
}

/** POST /switches/{id}/ssh-host-key/probe and the DHCP source variant. */
export interface SshHostKeyProbeResult {
  result: 'matched' | 'pending';
  key_type: string;
  fingerprint_sha256: string;
  host_key: SshHostKey;
}

/**
 * 409 detail of POST /switches when the host key check refused the device
 * during auto-detect. Carries no secret.
 */
export interface SshHostKeyRefusal {
  code: string;
  message: string;
  host: string;
  port: number;
  key_type: string | null;
  fingerprint: string | null;
  trusted_fingerprint: string | null;
}

/** Error codes of the host key check (scan, DHCP source, import, add switch). */
export const isSshHostKeyErrorCode = (code: string | null | undefined): boolean =>
  typeof code === 'string' && code.startsWith('ssh_host_key_');

/** Reads the structured refusal out of an ApiError body, if there is one. */
export const sshHostKeyRefusalFrom = (data: unknown): SshHostKeyRefusal | null => {
  if (!data || typeof data !== 'object' || !('detail' in data)) return null;
  const detail = (data as { detail?: unknown }).detail;
  if (!detail || typeof detail !== 'object') return null;
  const d = detail as Partial<SshHostKeyRefusal>;
  if (!isSshHostKeyErrorCode(d.code)) return null;
  return {
    code: String(d.code),
    message: typeof d.message === 'string' ? d.message : '',
    host: typeof d.host === 'string' ? d.host : '',
    port: typeof d.port === 'number' ? d.port : 22,
    key_type: typeof d.key_type === 'string' ? d.key_type : null,
    fingerprint: typeof d.fingerprint === 'string' ? d.fingerprint : null,
    trusted_fingerprint: typeof d.trusted_fingerprint === 'string' ? d.trusted_fingerprint : null,
  };
};


export interface Device {
  id: number;
  mac_address: string;
  ip_address: string | null;
  vlan: string | null;
  port: string | null;
  vendor: string | null;
  hostname: string | null;
  device_type: string | null;
  os_type: string | null;
  os_version: string | null;
  model: string | null;
  first_seen: string;
  last_seen: string;
  is_active: boolean;
  // Displayable status (derived server-side).
  status?: EntityStatus;
  // Classification labels
  os_family?: string | null;
  os_label?: string | null;
  vendor_label?: string | null;
  classified_at?: string | null;
  // Smart device categorisation
  device_kind?: DeviceKind | null;
  device_kind_classified_at?: string | null;
}

/** Shared status enum for switches AND devices. */
export type EntityStatus = 'online' | 'offline' | 'warning' | 'unknown';

/** Operator-friendly device categories produced by
 * backend/device_classifier.py. `null` means "unsure / unclassified".
 */
export type DeviceKind =
  | 'workstation'
  | 'server'
  | 'printer'
  | 'mobile'
  | 'iot'
  | 'network-equipment';

/**
 * Per-switch SSH profile (backend netmapper/ssh_profiles.py):
 * default (the default) follows the global setting ssh_profile_default;
 * strict removes CBC ciphers and MD5/SHA1 MACs; compat keeps the full
 * default list for older switches; legacy (asyncssh) also allows SHA-1 key
 * exchange, ssh-rsa and DSA host keys; telnet connects in clear text.
 */
export type SshProfile = 'default' | 'strict' | 'compat' | 'legacy' | 'telnet';

/** Values the global default SSH profile may take (no telnet). */
export type GlobalSshProfile = 'strict' | 'compat' | 'legacy';

/** GET /switches/ssh-profile. */
export interface SshProfileDefaults {
  default: GlobalSshProfile;
  legacy_device_types: string[];
  telnet_device_types: string[];
}

/** POST /switches/ssh-profile. Telnet is set per switch only. */
export interface BulkSshProfileInput {
  switch_ids: number[];
  ssh_profile: Exclude<SshProfile, 'telnet'>;
}

export interface BulkSshProfileResponse {
  ssh_profile: SshProfile;
  updated: number[];
  unchanged: number[];
  not_found: number[];
}

export interface Switch {
  id: number;
  name: string;
  ip_address: string;
  /**
   * Login name (SSH user, or the SNMPv3 user). Returned by GET /switches.
   * The API never returns a password, SNMP community, SSH key or passphrase.
   */
  username: string;
  /** Null when device_type was not supplied and auto-detection is pending. */
  device_type: string | null;
  /** Null on legacy rows with no stored port. */
  port: number | null;
  is_active: boolean;
  last_scan: string | null;
  /** Hostname, model and firmware read by the last successful scan. */
  hostname?: string | null;
  model?: string | null;
  version?: string | null;
  /** Raw SNMP sysDescr (SNMP switches only); model / version are parsed from it. */
  sys_descr?: string | null;
  // SSH key auth
  auth_method: 'password' | 'ssh_key';
  has_ssh_key: boolean;
  /** SSH profile as stored. Missing on servers older than 0.4.0 (treat as strict). */
  ssh_profile?: SshProfile;
  /**
   * The profile a scan uses now: "default" resolved to the global default.
   * Missing on servers older than 0.4.0.
   */
  ssh_profile_effective?: Exclude<SshProfile, 'default'>;
  // Credential rotation tracking
  credentials_rotated_at?: string | null;
  // VLAN heatmap (per-switch device counts grouped by VLAN id)
  vlan_device_counts?: Record<string, number>;
  // Displayable status (derived server-side).
  status?: EntityStatus;
  last_scan_status?: 'success' | 'failure' | 'partial' | null;
  last_scan_error?: string | null;
  /** Machine-readable reason of the last failed scan, e.g. "ssh_host_key_changed". */
  last_scan_error_code?: string | null;
  /** Host key status of the switch's SSH endpoint. Set by GET /switches only. */
  ssh_host_key_status?: SshHostKeyStatus | null;
}

export interface SwitchInput {
  name: string;
  ip_address: string;
  username: string;
  password: string;
  /** Null means the backend will auto-detect the vendor from the SSH banner. */
  device_type: string | null;
  port?: number;
  // SSH key auth
  auth_method?: 'password' | 'ssh_key';
  ssh_key_private?: string;
  ssh_key_passphrase?: string;
  ssh_profile?: SshProfile;
}

// One IEEE vendor table (GET /system/oui-stats, the oui upload routes).
// source is where the table in use came from: an admin upload, the IEEE
// download, the snapshot that ships with NETMapper, or none.
export interface OuiTableStatus {
  registry: 'MA-L' | 'MA-M' | 'MA-S';
  prefix_bits: number;
  source: 'uploaded' | 'downloaded' | 'bundled' | 'none';
  entries: number;
  updated_at: string | null;
  file_name: string | null;
  has_upload: boolean;
  downloaded_at: string | null;
  bundled_date: string | null;
  ieee_url: string;
}

export interface OUIStats {
  oui_database: {
    total_vendors: number;
    cache_loaded: boolean;
    refresh_available: boolean;
    tables: OuiTableStatus[];
  };
  description: string;
}

export interface OuiRefreshResponse {
  results: { registry: string; ok: boolean; message: string }[];
  tables: OuiTableStatus[];
}

export interface OuiUploadResponse {
  registry: string;
  entries: number;
  tables: OuiTableStatus[];
}

export interface DashboardStats {
  totalDevices: number;
  activeDevices: number;
  inactiveDevices: number;
  totalSwitches: number;
  activeSwitches: number;
  lastScanTime: string | null;
  // topVendors reads `vendor_label` (classifier output)
  // with a fallback to the raw `vendor` OUI string when the classifier
  // has not run yet. Cap to top 10 in the API client so the chart stays
  // readable.
  topVendors: Array<{ vendor: string; count: number }>;
  devicesPerVlan: Array<{ vlan: string; count: number }>;
  // OS family distribution from classify_device. Empty when no
  // device has been classified yet.
  osFamilies: Array<{ os_family: string; count: number }>;
}

// Async scan flow types

/** Response body for POST /scan (HTTP 202). */
export interface ScanQueued {
  scan_id: number;
  status: 'queued';
}

/** Response body for GET /scans/{scan_id}. */
export interface ScanProgress {
  scan_id: number;
  status: 'pending' | 'running' | 'success' | 'failure';
  trigger: 'manual' | 'scheduled';
  started_at: string;
  completed_at: string | null;
  switches_total: number;
  switches_done: number;
  device_count: number | null;
  error_message: string | null;
  percent: number;
  /** Switch ids in scope (sorted), or null for all active switches. */
  switch_ids?: number[] | null;
}

// LLDP/CDP Neighbor (backend NeighborResponse)
export interface Neighbor {
  id: number;
  switch_id: number;
  local_port: string;
  neighbor_device: string | null;
  neighbor_port: string | null;
  neighbor_platform: string | null;
  /** Software version the neighbor advertises (LLDP-MED or LLDP system description). */
  neighbor_software_version?: string | null;
  neighbor_ip: string | null;
  neighbor_capabilities: string | null;
  discovered_at: string;
  last_seen: string;
}

// Alert (backend AlertResponse)
export interface AppAlert {
  id: number;
  alert_rule_id: number | null;
  device_id: number | null;
  alert_type: string;
  severity: string;
  title: string;
  message: string;
  context: Record<string, unknown> | null;
  is_acknowledged: boolean;
  acknowledged_at: string | null;
  acknowledged_by: string | null;
  created_at: string;
  // Why the alert fired. Null (or absent from an older backend) when the
  // alert has no recorded details.
  why?: AlertWhy | null;
}

// Why an alert fired (backend AlertWhy). Every field but `summary` may be null.
export interface AlertWhy {
  version: number;
  summary: string;
  source: string | null;
  rule: { id: number | null; name: string | null } | null;
  condition: string | null;
  threshold: number | string | null;
  observed: number | string | null;
  unit: string | null;
  window: string | null;
  target: {
    type: string | null;
    id: number | string | null;
    name: string | null;
    port: string | null;
  } | null;
  started_at: string | null;
  model: {
    name: string | null;
    label: string | null;
    reason: string | null;
    score: number | null;
    expected: number | null;
    expected_low: number | null;
    expected_high: number | null;
    actual: number | null;
    unit: string | null;
  } | null;
}

// "New since your last visit" (POST /me/visit). A null count means the
// user may not read that kind of object.
export interface NewSinceSummary {
  since: string | null;
  devices_new: number | null;
  alerts_new: number | null;
  alerts_resolved: number | null;
  switches_changed: number | null;
  switch_ids_changed: number[];
  scans_finished: number | null;
}

export interface VisitState {
  previous_visit_at: string | null;
  last_seen_at: string;
  new_visit: boolean;
  summary: NewSinceSummary;
}

// Notification channel (backend NotificationChannelResponse)
export interface NotificationChannel {
  id: number;
  name: string;
  type: string;
  is_active: boolean;
  config: Record<string, unknown>;
  /** HH:MM 24-hour start of quiet window (null = no quiet hours). */
  quiet_hours_start: string | null;
  /** HH:MM 24-hour end of quiet window (null = no quiet hours). */
  quiet_hours_end: string | null;
  created_at: string;
  updated_at: string;
}

// Alert rule (backend AlertRuleResponse)
export interface AlertRule {
  id: number;
  name: string;
  description: string | null;
  alert_type: string;
  severity: string;
  /** Max notifications per minute. null = unlimited. */
  throttle_per_minute: number | null;
  is_active: boolean;
  notification_channel_ids: number[];
  conditions: Record<string, unknown> | null;
  created_at: string;
  updated_at: string;
  /** False when the evaluator does not know alert_type: the rule never fires. */
  supported?: boolean;
  /** The supported type alert_type maps to (aliases resolved), or null. */
  canonical_type?: string | null;
}

// Notification channel create payload (backend NotificationChannelCreate)
export interface NotificationChannelInput {
  name: string;
  type: string;
  config: Record<string, unknown>;
  is_active: boolean;
  /** HH:MM 24-hour start of quiet window. Both must be set or both null. */
  quiet_hours_start?: string | null;
  /** HH:MM 24-hour end of quiet window. Both must be set or both null. */
  quiet_hours_end?: string | null;
}

// Alert rule create payload (backend AlertRuleCreate)
export interface AlertRuleInput {
  name: string;
  alert_type: string;
  notification_channel_ids: number[];
  severity: string;
  description: string | null;
  is_active: boolean;
  conditions: Record<string, unknown> | null;
  /** Max notifications per minute. null = unlimited (>= 1 if set). */
  throttle_per_minute?: number | null;
}

// Authenticated user (backend auth.py UserResponse, GET /auth/me)
export interface AuthUser {
  id: number;
  username: string;
  role: string;
  is_active: boolean;
  is_superuser: boolean;
  // T21 / C4: when true the user is gated to the change-password screen
  // until they POST /auth/change-password. Every other endpoint 403s
  // with detail "Password change required.".
  must_change_password: boolean;
  // Effective permission keys of the user's role (GET /auth/me). Used only
  // to hide navigation; the backend checks every route on its own.
  permissions?: string[];
}

/**
 * True when the user may use the network tools (`tools:run`). An older
 * backend that sends no permission list falls back to the role.
 */
export const canRunTools = (user: Pick<AuthUser, 'role' | 'permissions'> | null): boolean => {
  if (!user) return false;
  if (Array.isArray(user.permissions)) return user.permissions.includes('tools:run');
  return user.role === 'admin' || user.role === 'operator';
};

/**
 * True when the user may trust, forget and fetch SSH host keys
 * (`ssh_host_keys:manage`). An older backend that sends no permission list
 * falls back to the admin role. Only hides buttons; the API checks itself.
 */
export const canManageSshHostKeys = (
  user: Pick<AuthUser, 'role' | 'permissions'> | null,
): boolean => {
  if (!user) return false;
  if (user.role === 'admin') return true;
  if (Array.isArray(user.permissions)) return user.permissions.includes('ssh_host_keys:manage');
  return false;
};

/**
 * Permission keys the UI checks (backend `netmapper/permissions.py`).
 * Admin-only routes use `require_admin` instead; see `isAdminUser`.
 */
export type PermissionKey =
  | 'devices:read'
  | 'devices:write'
  | 'switches:read'
  | 'switches:write'
  | 'ssh_host_keys:manage'
  | 'scan:trigger'
  | 'tools:run'
  | 'alerts:read'
  | 'alerts:write'
  | 'alerts:acknowledge'
  | 'alert_rules:read'
  | 'alert_rules:write'
  | 'notifications:read'
  | 'notifications:manage'
  | 'users:read'
  | 'users:manage'
  | 'roles:read'
  | 'roles:manage'
  | 'schedules:read'
  | 'schedules:manage'
  | 'audit:read'
  | 'audit:prune'
  | 'system:settings'
  | 'ai:query'
  | 'legal:manage';

// Seed permissions of the built-in roles (backend permissions.py). Used only
// when an older backend sends no permission list on /auth/me.
const LEGACY_ROLE_PERMISSIONS: Record<string, readonly PermissionKey[]> = {
  operator: [
    'devices:read', 'devices:write', 'switches:read', 'switches:write',
    'scan:trigger', 'tools:run', 'alerts:read', 'alerts:acknowledge',
    'alert_rules:read', 'notifications:read', 'schedules:read', 'users:read',
    'roles:read', 'audit:read', 'ai:query',
  ],
  viewer: [
    'devices:read', 'switches:read', 'alerts:read', 'alert_rules:read',
    'notifications:read', 'schedules:read', 'users:read', 'roles:read',
    'audit:read',
  ],
};

type PermissionSubject = Pick<AuthUser, 'role' | 'permissions'> & {
  is_superuser?: boolean;
};

/**
 * True for an admin (role `admin` or superuser), the same test as the
 * backend `require_admin` dependency.
 */
export const isAdminUser = (user: PermissionSubject | null): boolean =>
  !!user && (user.role === 'admin' || user.is_superuser === true);

/**
 * True when the user holds `key`. Admins hold every key, like on the
 * backend. An older backend that sends no permission list falls back to the
 * seed permissions of the role. Only hides UI; the API checks every route.
 */
export const hasPermission = (user: PermissionSubject | null, key: PermissionKey): boolean => {
  if (!user) return false;
  if (isAdminUser(user)) return true;
  if (Array.isArray(user.permissions)) return user.permissions.includes(key);
  return (LEGACY_ROLE_PERMISSIONS[user.role] ?? []).includes(key);
};

export interface ChangePasswordInput {
  old_password: string;
  new_password: string;
}

// Login credentials (POST /auth/login/json body)
export interface LoginCredentials {
  username: string;
  password: string;
}

// Login response (backend auth.py TokenResponse)
export interface TokenResponse {
  access_token: string;
  token_type: string;
}

export const ALERT_SEVERITIES = ['info', 'warning', 'critical'] as const;

export const NOTIFICATION_CHANNEL_TYPES = [
  'email',
  'slack',
  'teams',
  'telegram',
  'webhook',
] as const;

// Batch credential import (T11 - POST /switches/import)
export type ImportAction = 'add' | 'update' | 'skip' | 'error';

export interface ImportRow {
  line_no: number;
  name: string | null;
  ip_address: string | null;
  device_type: string | null;
  port: number | null;
  action: ImportAction;
  error: string | null;
  /** Machine-readable reason of an error row, e.g. "ssh_host_key_changed". */
  error_code?: string | null;
}

export interface ImportSummary {
  total: number;
  added: number;
  updated: number;
  skipped: number;
  failed: number;
}

export interface ImportResponse {
  mode: 'dry_run' | 'commit';
  on_conflict: 'skip' | 'update' | 'error';
  summary: ImportSummary;
  rows: ImportRow[];
}

// Bulk device action (B2 - POST /devices/bulk-action)
export interface DeviceBulkActionResponse {
  action: string;
  requested: number;
  affected: number;
  not_found: number[];
}

// Device change-event observation (T10 - GET /devices/{id}/history)
// Mirrors backend DeviceObservationResponse verbatim.
export type DeviceEventType = 'new' | 'moved' | 'ip_changed' | 'offline' | 'online';

export interface DeviceObservation {
  id: number;
  device_id: number;
  mac_address: string;
  switch_id: number | null;
  port: string | null;
  vlan: string | null;
  ip_address: string | null;
  event_type: DeviceEventType;
  observed_at: string;
  scan_id: number | null;
}

// Scan schedule (/scan-schedules; supports target_all_switches)
export interface ScanSchedule {
  id: number;
  // null when target_all_switches=true
  switch_id: number | null;
  interval_seconds: number;
  enabled: boolean;
  // When true this schedule fires against every active switch
  target_all_switches: boolean;
  created_at: string;
  updated_at: string;
}

export interface ScanScheduleCreateInput {
  // null when target_all_switches=true (XOR enforced by backend)
  switch_id: number | null;
  interval_seconds: number;
  enabled: boolean;
  // Pass true + switch_id=null for a bulk all-switches schedule
  target_all_switches?: boolean;
}

export interface ScanScheduleUpdateInput {
  interval_seconds?: number;
  enabled?: boolean;
  // Flip the all-switches flag; if setting to false, switch_id required
  target_all_switches?: boolean;
  switch_id?: number | null;
}

// Welcome status (GET /me/welcome-status)
export interface WelcomeStatusResponse {
  welcome_seen: boolean;
}

export const DEVICE_TYPES = [
  { value: 'hp_comware', label: 'HP Comware (A5120, 5900)' },
  { value: 'hp_procurve', label: 'HP ProCurve (2510, 2610, 2810, 2910)' },
  { value: 'aruba_aoscx', label: 'Aruba AOS-CX (CX 6xxx, 8xxx, 10xxx)' },
  { value: 'aruba_aos', label: 'Aruba AOS (2530, 2920, 2930, 3810, 5400)' },
  { value: 'cisco_ios', label: 'Cisco IOS (Catalyst 2960, 3560, 3750, 3850, 9300)' },
  { value: 'cisco_nxos', label: 'Cisco NX-OS (Nexus)' },
  { value: 'juniper_junos', label: 'Juniper JunOS (EX/QFX)' },
  { value: 'dell_os10', label: 'Dell OS10 (S3000, S4100, S5200, Z9100)' },
  { value: 'extreme_exos', label: 'Extreme Networks EXOS (X440, X450, X460)' },
  { value: 'nokia_srl', label: 'Nokia SR Linux' },
  { value: 'sonic', label: 'SONiC (open-source NOS)' },
  // SNMP polling (UDP 161, no SSH). The Password field carries the
  // community (v1, v2c) or the auth key (v3, with Username as the user).
  { value: 'snmpv1', label: 'SNMP v1 (community, clear text)' },
  { value: 'snmp', label: 'SNMP v2c (community, clear text)' },
  { value: 'snmpv3', label: 'SNMP v3 (user and auth key)' },
  // Mock drivers - never open SSH. Generate 5-10 fake devices per scan
  // styled like the corresponding real vendor (Cisco-style ports, Aruba
  // 1/1/x, Juniper ge-0/0/x, etc). Useful for UI-feature smoke tests
  // without needing a physical switch or containerlab lab. The fake IPs
  // entered in Add-Switch are never contacted.
  { value: 'mock', label: 'Mock - generic (no real SSH)' },
  { value: 'cisco_mock', label: 'Mock - Cisco-style (no real SSH)' },
  { value: 'cisco_nexus_mock', label: 'Mock - Cisco Nexus-style (no real SSH)' },
  { value: 'aruba_mock', label: 'Mock - Aruba-style (no real SSH)' },
  { value: 'juniper_mock', label: 'Mock - Juniper-style (no real SSH)' },
  { value: 'dell_mock', label: 'Mock - Dell-style (no real SSH)' },
  { value: 'extreme_mock', label: 'Mock - Extreme-style (no real SSH)' },
  { value: 'hp_procurve_mock', label: 'Mock - HP ProCurve-style (no real SSH)' },
  { value: 'snmp_mock', label: 'Mock - SNMP with VLANs (no real SNMP)' },
];

/** SNMP device types whose community travels in clear text. */
export const SNMP_CLEAR_TEXT_DEVICE_TYPES = ['snmpv1', 'snmp'];

// ============================================================
// Admin console types
// ============================================================

// Admin user (GET /admin/users item, POST /admin/users response)
// Mirrors backend AdminUserResponse (never includes password fields).
export interface AdminUser {
  id: number;
  username: string;
  email: string | null;
  role: string;
  is_active: boolean;
  must_change_password: boolean;
  // Service user: cannot sign in, only owns API tokens (migration 0058).
  is_service_account?: boolean;
  last_login_at: string | null;
  created_at: string;
  // Profile fields (migration 0044). All nullable.
  first_name?: string | null;
  last_name?: string | null;
  avatar_url?: string | null;
  job_title?: string | null;
  phone?: string | null;
}

// Body for POST /admin/users
export interface AdminUserCreateInput {
  username: string;
  password: string;
  email?: string;
  role: string;
  // Profile fields (all optional at create time).
  first_name?: string;
  last_name?: string;
  avatar_url?: string;
  job_title?: string;
  phone?: string;
}

// Body for PATCH /admin/users/{id}
export interface AdminUserUpdateInput {
  email?: string;
  role?: string;
  is_active?: boolean;
  // Profile fields.
  first_name?: string;
  last_name?: string;
  avatar_url?: string;
  job_title?: string;
  phone?: string;
}

// /me/profile GET response + PUT body
export interface UserProfile {
  username: string;
  email: string | null;
  first_name: string | null;
  last_name: string | null;
  avatar_url: string | null;
  job_title: string | null;
  phone: string | null;
  // Optional organisation and locale columns.
  department: string | null;
  team: string | null;
  location: string | null;
  employee_id: string | null;
  timezone: string | null;
  locale: string | null;
  theme: string | null;
  // Computed on read; not stored.
  display_name: string | null;
}

export interface UserProfileUpdateInput {
  email?: string;
  first_name?: string;
  last_name?: string;
  avatar_url?: string;
  job_title?: string;
  phone?: string;
  // Optional organisation and locale columns.
  department?: string;
  team?: string;
  location?: string;
  employee_id?: string;
  timezone?: string;
  locale?: string;
  theme?: string;
}

// GET /admin/roles response: { admin: [perm, ...], operator: [...], viewer: [...] }
export type RoleMap = Record<string, string[]>;

// GET /admin/permissions response shape
export interface PermissionMap {
  permission_to_roles: Record<string, string[]>;
  route_permissions: Record<string, string>;
  // What an API token needs per route: read, write, session or none.
  route_token_scopes?: Record<string, 'read' | 'write' | 'session' | 'none'>;
  // The permission catalog, as GET /admin/rbac/permissions returns it.
  permissions?: RbacPermission[];
  // "METHOD /path" to the extension id, for the routes of extensions.
  route_extensions?: Record<string, string>;
}

// Query params for GET /admin/audit-log
export interface AuditLogQuery {
  actor?: string;
  action?: string;
  target_type?: string;
  target_id?: string;
  from_time?: string;
  to_time?: string;
  limit?: number;
  offset?: number;
}

// Single audit log row (from backend AuditLogResponse)
export interface AuditLogRow {
  id: number;
  actor_username: string | null;
  actor_id: number | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  context: Record<string, unknown> | null;
  occurred_at: string;
  request_ip: string | null;
  // API token behind the request (null for a web session). Name and prefix
  // are null when the token row no longer exists.
  api_token_id?: number | null;
  api_token_name?: string | null;
  api_token_prefix?: string | null;
}

// Body for POST /admin/service-users
export interface ServiceUserCreateInput {
  username: string;
  role: string;
}

// API token metadata (GET /admin/api-tokens item). Never holds the secret.
export interface ApiToken {
  id: number;
  name: string;
  token_prefix: string;
  scope: string;
  expires_at: string | null;
  last_used_at: string | null;
  created_at: string;
  revoked_at: string | null;
  is_active: boolean;
  owner_id: number;
  owner_username: string;
  owner_is_service_account: boolean;
}

// Create / rotate response: the plaintext is shown once.
export interface ApiTokenCreated extends ApiToken {
  plaintext_token: string;
}

// Body for POST /admin/users/{id}/api-tokens
export interface ApiTokenCreateInput {
  name: string;
  scope: string;
  expires_in_days?: number;
}

// GET /admin/audit-log response envelope
export interface AuditLogResponse {
  total: number;
  limit: number;
  offset: number;
  rows: AuditLogRow[];
}

// GET /admin/system response
export interface SystemSnapshot {
  version: string;
  python_version: string;
  db_url_kind: string;
  db_size_mb: number | null;
  uptime_seconds: number;
  scan_count: number;
  switch_count: number;
  device_count: number;
  user_count: number;
  alert_rule_count: number;
  channel_count: number;
  scheduler_jobs: string[] | null;
}

// POST /admin/users/{id}/reset-password response
export interface AdminResetPasswordResponse {
  username: string;
  temp_password: string;
  must_change_password: boolean;
}

// ============================================================
// Alerting types
// ============================================================

// Pre-built alert rule template (GET /alert-rule-templates)
export interface AlertRuleTemplate {
  name: string;
  rule_type: string;
  severity: string;
  condition_default: string;
  description: string;
  /** False when the evaluator cannot fire this template's type yet. */
  supported?: boolean;
}

// Per-attempt delivery audit row (GET /alerts/{alert_id}/deliveries)
export interface AlertDelivery {
  id: number;
  alert_id: number;
  channel_id: number | null;
  attempted_at: string;
  status: "delivered" | "failed" | "skipped";
  error_message: string | null;
  latency_ms: number | null;
}

// ============================================================
// Classification, network tool and log settings types
// ============================================================

// POST /devices/classify response
export interface ClassifyResponse {
  classified: number;
  message: string;
}

// Network tools responses

/** Single DNS resolution result from GET /tools/dns */
export interface ToolsDnsResult {
  resolver: string;
  ip: string | null;
  latency_ms: number | null;
  error?: string | null;
}

/** Ping result from GET /tools/ping */
export interface ToolsPingResult {
  target: string;
  sent: number;
  received: number;
  avg_ms: number | null;
  min_ms: number | null;
  max_ms: number | null;
  loss_percent: number;
}

/** Single traceroute hop from GET /tools/traceroute */
export interface ToolsTracerouteHop {
  hop: number;
  ip: string | null;
  latency_ms: number | null;
}

/** Single port-scan result from GET /tools/port-scan */
export interface ToolsPortScanResult {
  port: number;
  status: string;
  latency_ms: number | null;
}

/** MTU probe result from GET /tools/mtu */
export interface ToolsMtuResult {
  path_mtu: number | null;
  fragments: boolean;
}

// Log settings
export type LogLevel = 'DEBUG' | 'INFO' | 'WARNING' | 'ERROR';

export interface LogSettings {
  id: number;
  level: LogLevel;
  retention_days: number;
  updated_at: string;
  updated_by: number | null;
}

export interface LogSettingsInput {
  level?: LogLevel;
  // null clears the saved value, so NETMAPPER_AUDIT_RETENTION_DAYS applies again.
  retention_days?: number | null;
}

// Alert rule test-fire response shape
export interface AlertRuleTestFireResponse {
  fired: boolean;
  channels: Array<{
    id: number;
    name: string;
    delivery_status: string;
  }>;
}

// ============================================================
// DHCP lease and AI provider types
// ============================================================

// DHCP lease snapshot (GET /dhcp/leases)
export interface DhcpLease {
  id: number;
  ip_address: string;
  mac_address: string;
  hostname: string | null;
  subnet_id: number | null;
  client_id: string | null;
  valid_lifetime: number | null;
  expires_at: string | null;
  state: string;
  source: string;
  fetched_at: string;
}

// AI provider identifier.
// Keep in sync with backend `_VALID_AI_PROVIDERS` in main.py.
export type AIProvider =
  | 'openai'
  | 'anthropic'
  | 'openrouter'
  | 'local'
  | 'copilot'  // Azure OpenAI / Microsoft Copilot
  | 'gemini'   // Google AI Studio
  | 'groq';    // Groq Cloud

// AI config entry (GET /me/ai-configs item, POST /me/ai-configs response)
// api_key is NEVER in the response; use has_key to check presence.
export interface UserAIConfig {
  id: number;
  user_id: number;
  provider: AIProvider;
  has_key: boolean;
  model: string | null;
  base_url: string | null;
  scope: string;
  is_active: boolean;
  created_at: string;
  updated_at: string;
  // Usage tracking. last_used_at is null until first /ai/query
  // or /test invocation against this row.
  last_used_at: string | null;
  total_queries: number;
  total_tokens_in: number;
  total_tokens_out: number;
  last_status: 'ok' | 'error' | null;
  last_error: string | null;
}

// Response for POST /me/ai-configs/{id}/test
export interface AIConfigTestResponse {
  ok: boolean;
  detail: string;
  answer_preview?: string;
  iterations?: number;
}

// Body for POST /me/ai-configs
export interface AIConfigCreateInput {
  provider: AIProvider;
  api_key: string;
  model?: string;
  base_url?: string;
  scope?: string;
}

// Body for PATCH /me/ai-configs/{id}
export interface AIConfigPatchInput {
  api_key?: string;
  model?: string;
  base_url?: string;
  scope?: string;
  is_active?: boolean;
}

// The `result` of GET /update-check (null when no check has completed yet),
// plus the envelope's checked_at. Drives the AppBar update chip.
export interface UpdateCheckResult {
  latest_version: string;
  release_url: string;
  release_notes: string;
  is_newer: boolean;
  checked_at: string;
}

/** The four release.env keys that scripts/upgrade.sh takes. */
export type ReleaseEnvKey =
  | 'NETMAPPER_VERSION'
  | 'NETMAPPER_BACKEND_DIGEST'
  | 'NETMAPPER_FRONTEND_DIGEST'
  | 'NETMAPPER_POSTGRES_DIGEST';

/** Latest GitHub release, as GET /update-check gives it to admins. */
export interface UpdateReleaseDetails {
  latest_version: string;
  is_newer: boolean;
  release_date: string | null;
  release_url: string;
  /** Markdown, capped by the server. */
  release_notes: string;
  release_notes_truncated: boolean;
  breaking: boolean;
  /** Published versions between the running and the latest one, oldest first. */
  skipped_versions: string[];
  /** False when older skipped versions may be missing from the list. */
  skipped_versions_complete: boolean;
  /** Validated values only; a missing key failed validation. */
  release_env: Partial<Record<ReleaseEnvKey, string>>;
  release_env_error: string | null;
}

/** GET /update-check and POST /update-check/refresh. The optional fields
 *  are sent to admins only. */
export interface UpdateCheckResponse {
  result: Omit<UpdateCheckResult, 'checked_at'> | null;
  checked_at: string | null;
  current_version: string;
  enabled?: boolean;
  error?: string | null;
  details?: UpdateReleaseDetails | null;
  details_error?: string | null;
  refresh_cooldown_seconds?: number;
  next_refresh_at?: string | null;
}

// ============================================================
// AI Chat conversation types
// Mirrors backend AIConversationResponse / AIMessageResponse /
// AIConversationDetailResponse in main.py.
// ============================================================

/** Summary row returned by GET /me/ai-conversations. */
export interface AIConversationResponse {
  id: number;
  user_id: number;
  title: string | null;
  provider: string;
  model: string | null;
  created_at: string;   // ISO 8601
  updated_at: string;   // ISO 8601
  message_count: number;
  /** Non-null when the conversation has been pinned. */
  pinned_at?: string | null;
}

/** Single message row. role='tool' carries tool metadata in tool_calls_json. */
export interface AIMessageResponse {
  id: number;
  conversation_id: number;
  role: 'user' | 'assistant' | 'tool';
  content: string;
  /** JSON-encoded [{name, args, result_summary}, ...] or null. */
  tool_calls_json: string | null;
  created_at: string;   // ISO 8601
}

/** Full conversation from GET /me/ai-conversations/{id} - includes all messages oldest-first. */
export interface AIConversationDetailResponse extends AIConversationResponse {
  messages: AIMessageResponse[];
}

// ============================================================
// 2FA TOTP types
// Mirrors backend /me/2fa/* response shapes.
// ============================================================

/**
 * GET /me/2fa/status response.
 * enabled: whether 2FA is currently active for this user.
 * verified_at: ISO 8601 timestamp of the last successful TOTP verify (null if never verified).
 * backup_codes_remaining: how many unused backup codes the user still has.
 */
export interface TwoFactorStatus {
  enabled: boolean;
  verified_at: string | null;
  backup_codes_remaining: number;
}

/**
 * POST /me/2fa/setup response.
 * secret: the raw base32 TOTP secret (for manual entry into authenticator apps).
 * provisioning_uri: the otpauth:// URI (encodes secret + issuer + account).
 * backup_codes: array of 10 one-time-use recovery codes shown once at setup.
 */
export interface TwoFactorSetupResponse {
  secret: string;
  provisioning_uri: string;
  backup_codes: string[];
}

/**
 * POST /me/2fa/regenerate-backup-codes response.
 * backup_codes: the new set of 10 backup codes (old ones are invalidated).
 */
export interface TwoFactorBackupCodesResponse {
  backup_codes: string[];
}

/**
 * Login extension: when 2FA is enabled, POST /auth/login/json
 * returns this shape instead of the normal TokenResponse.
 * The caller must then present totp_token + a TOTP code to POST /auth/login/totp.
 */
export interface TotpRequiredResponse {
  login_state: 'totp_required';
  totp_token: string;
}

// ============================================================
// First-run guide
// ============================================================

/**
 * Bootstrap status derived from local API calls (no dedicated backend
 * endpoint needed). Each field tells whether one step of the first-run
 * guide is complete.
 */
export interface BootstrapStatus {
  /** True when at least one switch exists (GET /switches count > 0). */
  has_switch: boolean;
  /** True when a scan has run (scan history row or a switch last-scan time). */
  has_scan: boolean;
  /** True when at least one notification channel exists. */
  has_notification_channel: boolean;
  /** True when at least one scan schedule exists. */
  has_scan_schedule: boolean;
}

// ============================================================
// Retired Assets / Anomaly / Telemetry types
// Mirrors backend response shapes.
// ============================================================

/**
 * One retired asset row from GET /admin/retired-assets.
 * kind = "switch" | "device".
 */
export interface RetiredAsset {
  kind: 'switch' | 'device';
  id: number;
  name: string | null;
  ip_address: string | null;
  mac_address: string | null;
  retired_at: string;
  last_seen: string | null;
}

/**
 * Response from POST /admin/anomaly/scan.
 */
export interface AnomalyScanResult {
  findings_count: number;
  alerts_created: number;
}

/**
 * Response from GET /me/telemetry-status and POST /me/telemetry-status.
 */
export interface TelemetryStatus {
  anon_stats_enabled: boolean;
  crash_reporting_enabled: boolean;
}

/**
 * Body for POST /me/telemetry-status (partial update).
 */
export interface TelemetryStatusPatch {
  anon_stats_enabled?: boolean;
  crash_reporting_enabled?: boolean;
}

/**
 * Response from POST /admin/telemetry/send.
 */
export interface TelemetrySendResult {
  sent: boolean;
}

/**
 * Response from GET /admin/telemetry and PUT /admin/telemetry.
 * `source` says where the effective value came from. A saved value wins over
 * NETMAPPER_TELEMETRY_ENABLED. `env_locked` is true only when
 * NETMAPPER_SETTINGS_ENV_LOCK is on and the env var is set: the switch is
 * then read-only.
 */
export interface AdminTelemetryStatus {
  telemetry_enabled: boolean;
  source: 'env' | 'setting' | 'default';
  env_locked: boolean;
  /** NETMAPPER_TELEMETRY_ENABLED has a valid value. */
  env_set?: boolean;
  /** The NETMAPPER_TELEMETRY_ENABLED value, null when unset. */
  env_value?: boolean | null;
  /** False when neither a PostHog key and host nor a collector URL is set: nothing is ever sent. */
  destination_configured: boolean;
}

// ============================================================
// Legal document types
// Mirrors backend /legal/* and /admin/legal/* shapes.
// ============================================================

export interface LegalDocumentSummary {
  id: number;
  slug: string;
  title: string;
  version: string;
}

export interface LegalDocument extends LegalDocumentSummary {
  body_md: string | null;
  is_active: boolean;
}

export interface LegalAcceptanceRecord {
  id: number;
  user_id: number;
  document_id: number;
  document_version: string;
  accepted_at: string | null;
  accepted_ip: string | null;
}

// ============================================================
// Audit-log retention types
// Mirrors backend AuditRetentionResponse and AuditPruneResponse.
// ============================================================

export interface AuditRetentionInfo {
  retention_days: number;
  source: 'env' | 'db' | 'default';
  // NETMAPPER_AUDIT_RETENTION_DAYS has a valid value, and that value.
  env_set?: boolean;
  env_value?: number | null;
  // NETMAPPER_SETTINGS_ENV_LOCK is on and the env var is set: read-only.
  env_locked?: boolean;
  // A value saved on the Logs page wins over the env var.
  saved?: boolean;
  last_prune_at: string | null;
  last_prune_count: number | null;
  // Legal hold flag surfaced so admin UI can show the banner.
  legal_hold_active: boolean;
}

export interface AuditPruneResponse {
  deleted: number;
  retention_days: number;
}

// ============================================================
// User view preferences
// Mirrors backend UserViewPreferenceResponse in main.py.
// GET /me/preferences -> UserViewPreference[]
// GET /me/preferences/{kind} -> UserViewPreference
// PUT /me/preferences/{kind} body { value: any } -> UserViewPreference
// DELETE /me/preferences/{kind} -> 204
// ============================================================

export interface UserViewPreference {
  kind: string;
  value: unknown;
  updated_at: string;
}

// ============================================================
// Organization profile types
// Mirrors backend GET /organization and PUT /organization shapes.
// ============================================================

export interface OrganizationProfile {
  name: string | null;
  support_email: string | null;
  support_url: string | null;
  address: string | null;
  timezone: string | null;
  locale: string | null;
  accent_color: string | null;
  logo_url: string | null;
  updated_at: string | null;
  // Password policy
  password_min_length?: number | null;
  password_require_uppercase?: boolean | null;
  password_require_lowercase?: boolean | null;
  password_require_digit?: boolean | null;
  password_require_symbol?: boolean | null;
  password_max_age_days?: number | null;
  password_history_count?: number | null;
  // Session timeouts (minutes)
  session_idle_timeout_minutes?: number | null;
  session_absolute_timeout_minutes?: number | null;
  // IP / subnet / tag lists (arrays of CIDR/tag strings)
  admin_ip_allowlist?: string[] | null;
  default_device_tags?: string[] | null;
  discovery_subnet_allowlist?: string[] | null;
  discovery_subnet_blocklist?: string[] | null;
  // Rate cap and compliance
  notifications_per_hour_cap?: number | null;
  compliance_mode?: string | null;
  outbound_email_signature_md?: string | null;
  // Webhook secret (presence flag + rotation timestamp; secret never returned)
  has_org_webhook_secret?: boolean;
  org_webhook_secret_rotated_at?: string | null;
  // Compliance fields
  audit_log_external_archive_url?: string | null;
  data_residency_region?: string | null;
  legal_hold_active?: boolean;
  data_export_format?: string;
  // Opt-in for the AI suggest-action tier (default false).
  // When true, the assistant may include ```recommendation code blocks in
  // its answers. Nothing is auto-executed; the operator copies manually.
  ai_suggest_action_enabled?: boolean;
}

export interface OrganizationUpdate {
  name?: string | null;
  support_email?: string | null;
  support_url?: string | null;
  address?: string | null;
  timezone?: string | null;
  locale?: string | null;
  accent_color?: string | null;
  // Password policy
  password_min_length?: number | null;
  password_require_uppercase?: boolean | null;
  password_require_lowercase?: boolean | null;
  password_require_digit?: boolean | null;
  password_require_symbol?: boolean | null;
  password_max_age_days?: number | null;
  password_history_count?: number | null;
  // Session timeouts (minutes)
  session_idle_timeout_minutes?: number | null;
  session_absolute_timeout_minutes?: number | null;
  // IP / subnet / tag lists (sent as arrays; backend stores as JSON)
  admin_ip_allowlist?: string[] | null;
  default_device_tags?: string[] | null;
  discovery_subnet_allowlist?: string[] | null;
  discovery_subnet_blocklist?: string[] | null;
  // Rate cap and compliance
  notifications_per_hour_cap?: number | null;
  compliance_mode?: string | null;
  outbound_email_signature_md?: string | null;
  // Webhook secret (write-only; set to rotate the HMAC signing secret)
  org_webhook_secret?: string | null;
  // Compliance fields (all optional for partial PUT)
  audit_log_external_archive_url?: string | null;
  data_residency_region?: string | null;
  legal_hold_active?: boolean | null;
  data_export_format?: string | null;
  // Opt-in toggle for the AI suggest-action tier.
  ai_suggest_action_enabled?: boolean | null;
}

// ============================================================
// Advanced RBAC types
// Mirrors backend RbacPermissionResponse and RbacRoleResponse.
// Note: backend uses permission_keys (not permissions) to match
// the RbacRoleResponse Pydantic model.
// ============================================================

export interface RbacPermission {
  key: string;
  description: string;
  category: string;
  /** Id of the extension that adds the permission; null for a Core one. */
  extension?: string | null;
}

export interface RbacRole {
  id: number;
  name: string;
  description: string | null;
  is_system: boolean;
  /** The backend field is permission_keys. Maps to permission key strings. */
  permission_keys: string[];
  created_at: string;
  updated_at: string;
}

// ============================================================
// Per-switch port detail types
// Mirrors backend PortEntryResponse in main.py.
// GET /switches/{id}/ports -> PortEntry[]
// ============================================================

export interface PortEntry {
  if_index: number;
  name: string;
  admin_status: string;
  oper_status: string;
  speed_mbps: number | null;
  duplex: string | null;
  mac: string | null;
  alias: string | null;
  in_octets: number;
  out_octets: number;
  in_errors: number;
  out_errors: number;
  scanned_at: string | null;
}

// ============================================================
// VLAN ARP source priority types
// Mirrors backend VlanArpPriorityResponse in main.py.
// GET /admin/vlan-arp-priority -> VlanArpPriority[]
// POST /admin/vlan-arp-priority body: VlanArpPriorityCreate
// DELETE /admin/vlan-arp-priority/{rule_id} -> 204
// ============================================================

export interface VlanArpPriority {
  id: number;
  vlan_id: number;
  source_kind: string;
  priority: number;
  created_at: string;
  updated_at: string;
}

export interface VlanArpPriorityCreate {
  vlan_id: number;
  source_kind: string;
  priority: number;
}

// ============================================================
// Firewall channel kinds
// These are the vendor names used in FIREWALL_REGISTRY.
// Firewall ARP sources register as NotificationChannels with
// type = FirewallChannelKind so the scheduler can poll them.
// ============================================================

export type FirewallChannelKind = 'checkpoint' | 'fortinet' | 'palo_alto';

// ============================================================
// Operator UI types for maintenance windows, alert dry-run, audit export, compliance
// ============================================================

/** Organisation maintenance window (mirrors backend MaintenanceWindowResponse). */
export interface MaintenanceWindow {
  id: number;
  name: string;
  starts_at: string;
  ends_at: string;
  /** "none" | "daily" | "weekly" | "monthly" */
  recurrence: string;
  suppress_alerts: boolean;
  suppress_anomaly_scoring: boolean;
  suppress_telemetry_ping: boolean;
  notes: string | null;
  created_at: string;
  created_by_user_id: number | null;
}

export interface MaintenanceWindowInput {
  name: string;
  starts_at: string;
  ends_at: string;
  recurrence?: string;
  suppress_alerts?: boolean;
  suppress_anomaly_scoring?: boolean;
  suppress_telemetry_ping?: boolean;
  notes?: string | null;
}

/** Per-channel verdict from /alert-rules/{id}/dry-run. */
export interface AlertRuleDryRunChannel {
  channel_id: number;
  channel_name: string | null;
  channel_type: string | null;
  would_fire: boolean;
  /** Empty array when would_fire=true. Otherwise composes any of:
   * "rule_inactive" | "channel_missing" | "channel_inactive"
   * | "throttled" | "quiet_hours" | "rate_capped".
   */
  suppressed_by: string[];
}

export interface AlertRuleDryRunResponse {
  rule_id: number;
  rule_active: boolean;
  channels: AlertRuleDryRunChannel[];
  would_fire_count: number;
  suppressed_count: number;
}

/** Audit-log export filter inputs (mirror the backend query params). */
export interface AuditLogExportFilters {
  format?: 'csv' | 'jsonl' | 'syslog';
  since?: string;
  until?: string;
  action?: string;
  actor_id?: number;
  actor_username?: string;
  target_type?: string;
  target_id?: string;
}

/** JSON payload returned from /admin/compliance/export?format=json. */
export interface ComplianceReportJson {
  generated_at: string;
  compliance_mode: string;
  window_days: number;
  org_name: string | null;
  license: {
    state: string | null;
    customer: string | null;
    expires_at: string | null;
    days_remaining: number | null;
  };
  retention: {
    retention_days: number | null;
    data_residency_region: string | null;
    data_export_format: string | null;
    notifications_per_hour_cap: number | null;
  };
  rbac: {
    roles: Array<{
      name: string | null;
      description: string | null;
      permission_count: number;
    }>;
  };
  audit: {
    window_start: string;
    window_end: string;
    total_in_window: number;
    rows_shown: number;
    rows: Array<{
      occurred_at: string | null;
      actor_username: string | null;
      action: string | null;
      target_type: string | null;
      target_id: string | null;
    }>;
  };
}

// ============================================================
// Discovery + inventory features
// ============================================================

/** One device-side entry inside ScanDiffResponse. */
export interface ScanDiffDevice {
  id: number;
  mac_address: string;
  ip_address: string | null;
  switch_id: number | null;
  switch_name: string | null;
  port: string | null;
}

/** One moved entry inside ScanDiffResponse. */
export interface ScanDiffMoved {
  id: number;
  mac_address: string;
  old_switch_id: number | null;
  old_port: string | null;
  new_switch_id: number | null;
  new_port: string | null;
}

/** GET /scans/{a}/diff/{b} response. */
export interface ScanDiffResponse {
  scan_a: ScanDiffScan;
  scan_b: ScanDiffScan;
  added: ScanDiffDevice[];
  removed: ScanDiffDevice[];
  moved: ScanDiffMoved[];
  unchanged_count: number;
  /** Devices on a switch outside the other scan's scope; not listed. */
  out_of_scope_count?: number;
}

/** One scan's metadata inside ScanDiffResponse. */
export interface ScanDiffScan {
  id: number;
  started_at: string;
  switch_count: number;
  /** Switches the scan covered (sorted ids); null means all switches. */
  switch_ids?: number[] | null;
}

/** POST /devices/bulk-tag request body. */
export interface DevicesBulkTagInput {
  device_ids: number[];
  add_tags?: string[];
  remove_tags?: string[];
}

/** POST /devices/bulk-tag response. */
export interface DevicesBulkTagResponse {
  updated: number;
  not_found: number[];
}

/** POST /devices/classify-all response. */
export interface DevicesClassifyAllResponse {
  classified: number;
}

/** POST /switches/bulk-mark-rotated request body. */
export interface SwitchesBulkRotateInput {
  switch_ids: number[];
}

/** POST /switches/bulk-mark-rotated response. */
export interface SwitchesBulkRotateResponse {
  updated: number;
  not_found: number[];
}

/** One row of GET /switches/{id}/port-history. */
export interface PortHistoryRow {
  device_id: number;
  mac_address: string;
  port: string | null;
  occurred_at: string;
  change_kind: string;
}

// ============================================================
// AI search and prompt templates
// ============================================================

/** One row of GET /me/ai-conversations/search. */
export interface AISearchHit {
  conversation_id: number;
  conversation_title: string | null;
  snippet: string;
  matched_in: 'title' | 'message';
  message_id: number | null;
  occurred_at: string | null;
}

/** One row of GET /ai/prompt-templates. */
export interface AiPromptTemplate {
  id: number;
  name: string;
  body: string;
  /** null => org-wide template (admin-created). */
  user_id: number | null;
  created_at: string;
  updated_at: string;
}

/** POST /ai/prompt-templates body. */
export interface AiPromptTemplateInput {
  name: string;
  body: string;
  scope: 'mine' | 'org';
}

/** PUT /ai/prompt-templates/{id} body (partial). */
export interface AiPromptTemplatePatch {
  name?: string;
  body?: string;
}

/** GET /admin/ai-cache/stats response. */
export interface AiCacheStats {
  hits: number;
  misses: number;
  size: number;
  capacity: number;
  ttl_seconds: number;
}

// ============================================================
// Extensions
// ============================================================

/** One extension that is on and loaded. */
export interface EnabledExtension {
  id: string;
  version: string;
}

/** GET /extensions response. */
export interface EnabledExtensionList {
  extensions: EnabledExtension[];
}

/** What the manifest says an extension adds. */
export interface ExtensionProvides {
  route_prefixes: string[];
  permissions: string[];
  token_scopes: string[];
  channel_kinds: string[];
  audit_formats: string[];
  secrets_providers: string[];
  scheduler_coordinator: boolean;
  jobs: string[];
  ui: boolean;
}

/**
 * One item of GET /admin/extensions. For an extension that is not installed,
 * only the id, the last version and interface, the state and the times are known.
 */
export interface ExtensionInfo {
  id: string;
  name: string;
  summary: string;
  version: string;
  interface: string;
  installed: boolean;
  /** The stored on/off state. */
  enabled: boolean;
  /** NETMAPPER_EXTENSIONS_DISABLED names it. */
  killed: boolean;
  /** Imported by the worker that answered. */
  loaded: boolean;
  requires: string[];
  critical: boolean;
  data: { reads: string; sends: string } | null;
  provides: ExtensionProvides | null;
  first_seen_at: string | null;
  last_seen_at: string | null;
  /** The last change by an admin. */
  changed_at: string | null;
  restart_needed: boolean;
}

/** GET /admin/extensions response. */
export interface ExtensionInfoList {
  extensions: ExtensionInfo[];
}
