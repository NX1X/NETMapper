// API Service Layer for NETMapper
//
// Thin `fetch` wrapper. Replaces the previous axios client to drop the
// axios attack surface flagged by Dependabot (40+ alerts). Public API
// surface (switchApi/deviceApi/neighborApi/alertApi/notificationChannelApi/
// alertRuleApi/authApi) is unchanged so page-level callers do not move.
//
// C2: cookie-based auth. Every fetch carries `credentials: 'include'` so
// the browser sends the HttpOnly access_token cookie automatically.
// Mutating methods (POST/PUT/PATCH/DELETE) additionally send X-CSRF-Token
// read from the readable csrf_token cookie (double-submit cookie pattern).
// The Authorization: Bearer path is gone from the frontend; the backend
// still accepts it for backward-compat with tooling/scripts.

import type {
  Device,
  Switch,
  SwitchInput,
  OUIStats,
  OuiRefreshResponse,
  OuiUploadResponse,
  OuiTableStatus,
  DashboardStats,
  Neighbor,
  AppAlert,
  VisitState,
  NotificationChannel,
  NotificationChannelInput,
  AlertRule,
  AlertRuleInput,
  AuthUser,
  LoginCredentials,
  TokenResponse,
  ImportResponse,
  DeviceObservation,
  DeviceBulkActionResponse,
  ScanSchedule,
  ScanScheduleCreateInput,
  ScanScheduleUpdateInput,
  ChangePasswordInput,
  ScanQueued,
  ScanProgress,
  AdminUser,
  AdminUserCreateInput,
  AdminUserUpdateInput,
  ApiToken,
  ApiTokenCreated,
  ApiTokenCreateInput,
  ServiceUserCreateInput,
  RoleMap,
  PermissionMap,
  AuditLogQuery,
  AuditLogResponse,
  SystemSnapshot,
  AdminResetPasswordResponse,
  AlertRuleTemplate,
  AlertDelivery,
  ClassifyResponse,
  ToolsDnsResult,
  ToolsPingResult,
  ToolsTracerouteHop,
  ToolsPortScanResult,
  ToolsMtuResult,
  ToolKind,
  ToolRun,
  ToolRunKickoff,
  StatsInventory,
  StatsSwitches,
  StatsAlerts,
  DashboardLayout,
  DashboardLayoutResponse,
  DhcpSource,
  DhcpSourceCreateInput,
  DhcpSourceUpdateInput,
  DhcpSourceTestResult,
  DhcpProviderKind,
  LogSettings,
  LogSettingsInput,
  AlertRuleTestFireResponse,
  // DHCP leases and AI provider config
  DhcpLease,
  UserAIConfig,
  AIConfigCreateInput,
  AIConfigPatchInput,
  AIConfigTestResponse,
  UpdateCheckResponse,
  // AI Chat
  AIConversationResponse,
  AIConversationDetailResponse,
  AIMessageResponse,
  AIProvider,
  // Welcome status
  WelcomeStatusResponse,
  // User profile
  UserProfile,
  UserProfileUpdateInput,
  // 2FA
  TwoFactorStatus,
  TwoFactorSetupResponse,
  TwoFactorBackupCodesResponse,
  // First-run onboarding
  BootstrapStatus,
  // Retired Assets / Anomaly / Telemetry
  RetiredAsset,
  AnomalyScanResult,
  TelemetryStatus,
  TelemetryStatusPatch,
  TelemetrySendResult,
  AdminTelemetryStatus,
  // Legal
  LegalDocumentSummary,
  LegalDocument,
  LegalAcceptanceRecord,
  // Audit-log retention
  AuditRetentionInfo,
  AuditPruneResponse,
  // Advanced RBAC
  RbacPermission,
  RbacRole,
  // Organization profile
  OrganizationProfile,
  OrganizationUpdate,
  // Per-switch port detail
  PortEntry,
  // VLAN ARP source priority
  VlanArpPriority,
  VlanArpPriorityCreate,
  // SSH host keys
  SshHostKey,
  SshHostKeyProbeResult,
  SshHostKeyStatus,
  // Extensions
  EnabledExtensionList,
  ExtensionInfo,
  ExtensionInfoList,
} from '../types';
import { API_BASE_URL, ApiError, buildUrl, request } from './client';
import { getCsrfToken, notifyAuthChanged } from './authStore';

// Re-exported so existing `import { ApiError } from '../services/api'` keeps working.
export { ApiError };

// Device APIs
export const deviceApi = {
  // GET /devices?switch_id=N - optional filter by switch.
  // When switchId is provided, only devices seen on that switch are returned.
  getAll: (opts?: { switchId?: number }): Promise<Device[]> =>
    request<Device[]>('/devices', {
      params: opts?.switchId != null ? { switch_id: opts.switchId } : undefined,
    }),

  getById: (id: number): Promise<Device> => request<Device>(`/devices/${id}`),

  delete: async (id: number): Promise<void> => {
    await request<unknown>(`/devices/${id}`, { method: 'DELETE' });
  },

  // POST /devices/bulk-action - admin-only
  // Deletes or rescans up to 1000 devices in a single call.
  // 401 => notifyAuthChanged; 403 => notifyPermissionError called.
  bulkAction: (input: {
    action: 'delete' | 'rescan';
    device_ids: number[];
  }): Promise<DeviceBulkActionResponse> =>
    request<DeviceBulkActionResponse>('/devices/bulk-action', {
      method: 'POST',
      body: input,
    }),

  // GET /devices.csv - requires devices:read; triggers a browser file download.
  // Uses a direct fetch (not the JSON `request` wrapper) because the
  // response is a streaming CSV with Content-Disposition, not JSON.
  // C2: credentials:'include' added so cookies travel with the CSV fetch.
  downloadCsv: async (filters?: {
    vendor?: string;
    vlan?: string;
    switch_id?: number;
    is_active?: boolean;
  }): Promise<void> => {
    const params = new URLSearchParams();
    if (filters?.vendor !== undefined) params.append('vendor', filters.vendor);
    if (filters?.vlan !== undefined) params.append('vlan', filters.vlan);
    if (filters?.switch_id !== undefined)
      params.append('switch_id', String(filters.switch_id));
    if (filters?.is_active !== undefined)
      params.append('is_active', String(filters.is_active));

    const qs = params.toString();
    const url = `${API_BASE_URL}/devices.csv${qs ? `?${qs}` : ''}`;

    // Fetch the CSV with credentials so auth cookies travel, then hand it
    // to the browser as a Blob download (avoids navigation away from the
    // SPA and works on same-origin / proxied setups alike).
    const response = await fetch(url, { credentials: 'include' });
    if (!response.ok) {
      throw new ApiError(
        `CSV download failed with status ${response.status}`,
        response.status,
        null
      );
    }
    const blob = await response.blob();
    const objectUrl = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = objectUrl;
    anchor.download = 'devices.csv';
    anchor.style.display = 'none';
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    // Release the object URL after a tick so the browser has time to start
    // the download before we revoke the reference.
    setTimeout(() => URL.revokeObjectURL(objectUrl), 100);
  },

  // POST /devices/classify - admin+CSRF.
  // Re-runs OS/vendor classification on all Device rows.
  // Returns the number of rows classified.
  classify: (): Promise<ClassifyResponse> =>
    request<ClassifyResponse>('/devices/classify', { method: 'POST' }),

  // GET /devices/{device_id}/history
  // Returns change-event history newest-first.
  // Optional filters: event_type (one of 5 values) and limit (default 100, max 1000).
  getHistory: (
    deviceId: number,
    options?: { event_type?: string; limit?: number }
  ): Promise<DeviceObservation[]> =>
    request<DeviceObservation[]>(`/devices/${deviceId}/history`, {
      params: {
        event_type: options?.event_type,
        limit: options?.limit,
      },
    }),

  getStats: async (): Promise<DashboardStats> => {
    const devices = await deviceApi.getAll();
    const switches = await switchApi.getAll();

    const activeDevices = devices.filter(d => d.is_active).length;
    const inactiveDevices = devices.length - activeDevices;
    const activeSwitches = switches.filter(s => s.is_active).length;

    // Prefer `vendor_label` (classifier output) over the raw
    // `vendor` OUI string - the classifier normalises noisy OUI strings
    // and is the column users actually want to see. Fall back to
    // `vendor` for any device the classifier hasn't touched yet.
    const vendorCounts = devices.reduce((acc, device) => {
      const vendor = device.vendor_label || device.vendor || 'Unknown';
      acc[vendor] = (acc[vendor] || 0) + 1;
      return acc;
    }, {} as Record<string, number>);

    const topVendors = Object.entries(vendorCounts)
      .map(([vendor, count]) => ({ vendor, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);

    // Calculate devices per VLAN
    const vlanCounts = devices.reduce((acc, device) => {
      const vlan = device.vlan || 'Unknown';
      acc[vlan] = (acc[vlan] || 0) + 1;
      return acc;
    }, {} as Record<string, number>);

    const devicesPerVlan = Object.entries(vlanCounts)
      .map(([vlan, count]) => ({ vlan, count }))
      .sort((a, b) => b.count - a.count);

    // OS family distribution from classify_device. Devices the
    // classifier hasn't tagged are skipped (not bucketed as "unknown")
    // so the pie reflects what the classifier confidently labelled
    // rather than padding the unknown slice with raw scan noise.
    const osFamilyCounts = devices.reduce((acc, device) => {
      const fam = device.os_family;
      if (!fam) return acc;
      acc[fam] = (acc[fam] || 0) + 1;
      return acc;
    }, {} as Record<string, number>);

    const osFamilies = Object.entries(osFamilyCounts)
      .map(([os_family, count]) => ({ os_family, count }))
      .sort((a, b) => b.count - a.count);

    // Get last scan time
    const lastScanTime = switches
      .filter(s => s.last_scan)
      .map(s => new Date(s.last_scan!))
      .sort((a, b) => b.getTime() - a.getTime())[0]?.toISOString() || null;

    return {
      totalDevices: devices.length,
      activeDevices,
      inactiveDevices,
      totalSwitches: switches.length,
      activeSwitches,
      lastScanTime,
      topVendors,
      devicesPerVlan,
      osFamilies,
    };
  },
};

// Switch APIs
export const switchApi = {
  getAll: (): Promise<Switch[]> => request<Switch[]>('/switches'),

  create: (switchData: SwitchInput): Promise<Switch> =>
    request<Switch>('/switches', { method: 'POST', body: switchData }),

  update: (id: number, switchData: Partial<SwitchInput>): Promise<Switch> =>
    request<Switch>(`/switches/${id}`, { method: 'PUT', body: switchData }),

  delete: async (id: number): Promise<void> => {
    await request<unknown>(`/switches/${id}`, { method: 'DELETE' });
  },

  // Per-switch reachability health.
  getHealth: (id: number, windowMinutes = 60): Promise<SwitchHealth> =>
    request<SwitchHealth>(`/switches/${id}/health`, {
      params: { window_minutes: windowMinutes },
    }),
};

// Health response shape.
export interface SwitchHealth {
  switch_id: number;
  window_minutes: number;
  probes_count: number;
  success_count: number;
  failure_count: number;
  packet_loss_pct: number;
  avg_latency_ms: number | null;
  last_probe_at: string | null;
  last_probe_ok: boolean | null;
}

// Scan API (async scan flow)
export const scanApi = {
  // POST /scan -> 202 ScanQueued immediately. Throws ApiError with status 409
  // if a scan is already running; the ApiError.data field carries the JSON
  // body including the existing scan_id. With switchIds (non-empty), only
  // those switches are scanned; without, all active switches.
  start: (switchIds?: number[]): Promise<ScanQueued> =>
    request<ScanQueued>(
      '/scan',
      switchIds && switchIds.length > 0
        ? { method: 'POST', body: { switch_ids: switchIds } }
        : { method: 'POST' },
    ),

  // GET /scans/{scan_id} -> ScanProgress (polling endpoint).
  // Accepts an optional AbortSignal forwarded from useStartScan's
  // per-tick AbortController so cleanup can cancel in-flight poll requests.
  getStatus: (scanId: number, signal?: AbortSignal): Promise<ScanProgress> =>
    request<ScanProgress>(`/scans/${scanId}`, { signal }),
};

// System APIs
export const systemApi = {
  getOUIStats: (): Promise<OUIStats> => request<OUIStats>('/system/oui-stats'),

  /** POST /system/oui/refresh - download the three IEEE tables now. Admin + CSRF. */
  refreshOuiTables: (): Promise<OuiRefreshResponse> =>
    request<OuiRefreshResponse>('/system/oui/refresh', { method: 'POST' }),

  /** DELETE /system/oui/upload/{registry} - drop an uploaded table. Admin + CSRF. */
  removeOuiUpload: (registry: string): Promise<{ tables: OuiTableStatus[] }> =>
    request<{ tables: OuiTableStatus[] }>(
      `/system/oui/upload/${encodeURIComponent(registry)}`,
      { method: 'DELETE' }
    ),

  /** POST /system/oui/upload - multipart IEEE file (max 10 MB). Admin + CSRF. */
  uploadOuiTable: async (file: File): Promise<OuiUploadResponse> => {
    const csrf = getCsrfToken();
    const formData = new FormData();
    formData.append('file', file);
    const headers: Record<string, string> = {};
    if (csrf) headers['X-CSRF-Token'] = csrf;

    const response = await fetch(`${API_BASE_URL}/system/oui/upload`, {
      method: 'POST',
      headers,
      body: formData,
      credentials: 'include',
    });
    let parsed: unknown = null;
    try {
      parsed = await response.json();
    } catch {
      /* no JSON body */
    }
    if (!response.ok) {
      const msg =
        parsed && typeof parsed === 'object' && 'detail' in parsed
          ? String((parsed as { detail: unknown }).detail)
          : `Upload failed (${response.status})`;
      throw new ApiError(msg, response.status, parsed);
    }
    return parsed as OuiUploadResponse;
  },

  getHealth: (): Promise<{ status: string }> =>
    request<{ status: string }>('/health'),
};

// Neighbor APIs (LLDP/CDP)
export const neighborApi = {
  getAll: (switchId?: number): Promise<Neighbor[]> =>
    request<Neighbor[]>('/neighbors', {
      params: switchId ? { switch_id: switchId } : undefined,
    }),

  getBySwitch: (switchId: number): Promise<Neighbor[]> =>
    request<Neighbor[]>(`/switches/${switchId}/neighbors`),
};

// Alert APIs
export const alertApi = {
  getAll: (filters?: {
    alert_type?: string;
    severity?: string;
    is_acknowledged?: boolean;
  }): Promise<AppAlert[]> => request<AppAlert[]>('/alerts', { params: filters }),

  getById: (id: number): Promise<AppAlert> =>
    request<AppAlert>(`/alerts/${id}`),

  acknowledge: (
    id: number,
    acknowledgedBy: string
  ): Promise<{ message: string }> =>
    request<{ message: string }>(`/alerts/${id}/acknowledge`, {
      method: 'POST',
      params: { acknowledged_by: acknowledgedBy },
    }),

  delete: async (id: number): Promise<void> => {
    await request<unknown>(`/alerts/${id}`, { method: 'DELETE' });
  },

  // GET /alerts/{alert_id}/deliveries (admin-only on backend)
  getDeliveries: (alertId: number): Promise<AlertDelivery[]> =>
    request<AlertDelivery[]>(`/alerts/${alertId}/deliveries`),
};

// Notification channel APIs
export const notificationChannelApi = {
  getAll: (): Promise<NotificationChannel[]> =>
    request<NotificationChannel[]>('/notification-channels'),

  create: (channel: NotificationChannelInput): Promise<NotificationChannel> =>
    request<NotificationChannel>('/notification-channels', {
      method: 'POST',
      body: channel,
    }),

  delete: async (id: number): Promise<void> => {
    await request<unknown>(`/notification-channels/${id}`, {
      method: 'DELETE',
    });
  },

  // POST /notification-channels/{id}/test
  // Delivers a real test notification through the channel.
  // Returns delivered:true on success, delivered:false on channel-side failure.
  // Throws ApiError (422) if the channel is disabled or type is unknown.
  test: (
    id: number,
    body?: { subject?: string; message?: string }
  ): Promise<{ delivered: boolean; channel_type: string; channel_name: string }> =>
    request<{ delivered: boolean; channel_type: string; channel_name: string }>(
      `/notification-channels/${id}/test`,
      { method: 'POST', body: body ?? {} }
    ),

  // PATCH /notification-channels/{id}
  // Partial update of a channel's mutable fields (name, type, config including
  // quiet_hours_start/quiet_hours_end and any per-type secrets, is_active).
  // Returns the updated channel. Secrets in config are encrypted at rest by
  // the backend's EncryptedJSON column; they never appear in GET responses.
  update: (
    id: number,
    partial: Partial<NotificationChannelInput>
  ): Promise<NotificationChannel> =>
    request<NotificationChannel>(`/notification-channels/${id}`, {
      method: 'PATCH',
      body: partial,
    }),
};

// Alert rule APIs
export const alertRuleApi = {
  getAll: (): Promise<AlertRule[]> => request<AlertRule[]>('/alert-rules'),

  create: (rule: AlertRuleInput): Promise<AlertRule> =>
    request<AlertRule>('/alert-rules', { method: 'POST', body: rule }),

  delete: async (id: number): Promise<void> => {
    await request<unknown>(`/alert-rules/${id}`, { method: 'DELETE' });
  },

  // PATCH /alert-rules/{id} partial update (admin+CSRF)
  update: (
    id: number,
    partial: Partial<AlertRuleInput>
  ): Promise<AlertRule> =>
    request<AlertRule>(`/alert-rules/${id}`, { method: 'PATCH', body: partial }),

  // GET /alert-rule-templates
  listTemplates: (): Promise<AlertRuleTemplate[]> =>
    request<AlertRuleTemplate[]>('/alert-rule-templates'),

  // POST /alert-rules/{id}/test
  // Backend returns {fired, channels: [{id, name, delivery_status}]}.
  triggerTest: (id: number): Promise<AlertRuleTestFireResponse> =>
    request<AlertRuleTestFireResponse>(
      `/alert-rules/${id}/test`,
      { method: 'POST' }
    ),
};

// Auth API (frozen contract: POST /auth/login/json, GET /auth/me, POST /auth/logout)
//
// C2: login no longer stores anything in localStorage. The backend sets the
// access_token (HttpOnly) and csrf_token cookies; the browser manages them
// automatically. logout POSTs to the backend so it can revoke the jti and
// clear cookies server-side, then notifies auth subscribers so App.tsx
// flips to the Login screen.
//
// Self-service password recovery - three unauthenticated endpoints.
// All three intentionally omit CSRF (they are pre-auth) and the backend
// rate-limits them at 3/minute (write) or 10/minute (validate).
export const authApi = {
  login: async (credentials: LoginCredentials): Promise<TokenResponse> => {
    // The backend still returns access_token in the JSON body for tooling
    // backward-compat, but the SPA no longer stores or uses it.
    const data = await request<TokenResponse>('/auth/login/json', {
      method: 'POST',
      body: credentials,
    });
    return data;
  },

  me: (): Promise<AuthUser> => request<AuthUser>('/auth/me'),

  // POST /auth/change-password clears the must_change_password flag
  // and returns the same TokenResponse shape (with a fresh jti + csrf).
  // The new cookies are set on the response automatically.
  changePassword: (input: ChangePasswordInput): Promise<TokenResponse> =>
    request<TokenResponse>('/auth/change-password', {
      method: 'POST',
      body: input,
    }),

  logout: async (): Promise<void> => {
    try {
      // POST /auth/logout: backend clears both cookies and revokes the jti.
      // We fire and forget the 401/403 paths since we're logging out anyway.
      await request<void>('/auth/logout', { method: 'POST' });
    } catch {
      // Ignore errors (expired session, network glitch) - we always
      // treat the user as logged out after calling logout().
    }
    notifyAuthChanged();
  },

  // POST /auth/forgot-password -> 202 always (enumeration-safe).
  // Body: { username_or_email }. No CSRF required (pre-auth).
  forgotPassword: (usernameOrEmail: string): Promise<void> =>
    request<void>('/auth/forgot-password', {
      method: 'POST',
      body: { username_or_email: usernameOrEmail },
    }),

  // GET /auth/reset-password/{token} -> { username } on 200,
  // 404 when the token is invalid/expired/used. No CSRF required (pre-auth).
  validateResetToken: (token: string): Promise<{ username: string }> =>
    request<{ username: string }>(`/auth/reset-password/${token}`),

  // POST /auth/reset-password -> 200 on success, 422 on bad token
  // or policy violations. Body: { token, new_password }. No CSRF required.
  resetPassword: (
    token: string,
    newPassword: string
  ): Promise<{ detail: string }> =>
    request<{ detail: string }>('/auth/reset-password', {
      method: 'POST',
      body: { token, new_password: newPassword },
    }),

  // First-run bootstrap.
  //
  // getBootstrapStatus() polls a fresh deployment to detect the "no
  // users yet" state. The Login page calls it on mount and swaps the
  // sign-in form for a "create first admin" form when the response is
  // { needs_bootstrap: true }.
  //
  // bootstrapFirstAdmin() creates that first admin, sets the login
  // cookies, and returns the same TokenResponse shape as /auth/login.
  // Refuses (409) as soon as any user exists so it can never be used
  // to add a rogue admin. Needs the one-time setup code that the backend
  // prints to its log at startup (403 when it is missing or wrong).
  getBootstrapStatus: (): Promise<{ needs_bootstrap: boolean }> =>
    request<{ needs_bootstrap: boolean }>('/auth/bootstrap-status'),

  bootstrapFirstAdmin: (
    credentials: LoginCredentials & { setup_code: string }
  ): Promise<TokenResponse> =>
    request<TokenResponse>('/auth/bootstrap', {
      method: 'POST',
      body: credentials,
    }),
};

// Switch import API (POST /switches/import)
// The content string must already be read from the file (via file.text()).
// Passing a pre-read string lets the caller cache it across the dry-run
// and commit calls without re-reading the file - this matters because the
// user may have navigated away or the file handle may have been freed.
export const switchImportApi = {
  dryRun: (
    content: string,
    contentType: string,
    onConflict: string
  ): Promise<ImportResponse> =>
    request<ImportResponse>('/switches/import', {
      method: 'POST',
      params: { mode: 'dry_run', on_conflict: onConflict },
      headers: { 'Content-Type': contentType },
      rawBody: content,
    }),

  commit: (
    content: string,
    contentType: string,
    onConflict: string
  ): Promise<ImportResponse> =>
    request<ImportResponse>('/switches/import', {
      method: 'POST',
      params: { mode: 'commit', on_conflict: onConflict },
      headers: { 'Content-Type': contentType },
      rawBody: content,
    }),
};

// Scan schedule APIs (/scan-schedules; supports target_all_switches)
export const scanScheduleApi = {
  getAll: (): Promise<ScanSchedule[]> =>
    request<ScanSchedule[]>('/scan-schedules'),

  create: (input: ScanScheduleCreateInput): Promise<ScanSchedule> =>
    request<ScanSchedule>('/scan-schedules', { method: 'POST', body: input }),

  // PUT /scan-schedules/{switch_id} - keyed on switch PK (per-switch schedules only).
  update: (switch_id: number, input: ScanScheduleUpdateInput): Promise<ScanSchedule> =>
    request<ScanSchedule>(`/scan-schedules/${switch_id}`, {
      method: 'PUT',
      body: input,
    }),

  // PATCH /scan-schedules/{schedule_id} - keyed on schedule PK.
  // Use this for all-switches schedules (switch_id=null -> PUT won't work).
  patch: (schedule_id: number, input: ScanScheduleUpdateInput): Promise<ScanSchedule> =>
    request<ScanSchedule>(`/scan-schedules/${schedule_id}`, {
      method: 'PATCH',
      body: input,
    }),

  remove: (switch_id: number): Promise<unknown> =>
    request<unknown>(`/scan-schedules/${switch_id}`, { method: 'DELETE' }),
};

// Welcome modal API (/me/welcome-status, /me/welcome-seen)
// status() is safe to call on every app load (GET, no CSRF).
// markSeen() is idempotent; subsequent calls return 204 silently.
export const welcomeApi = {
  // GET /me/welcome-status -> {welcome_seen: boolean}
  status: (): Promise<WelcomeStatusResponse> =>
    request<WelcomeStatusResponse>('/me/welcome-status'),

  // POST /me/welcome-seen -> 204 (CSRF gated)
  markSeen: async (): Promise<void> => {
    await request<unknown>('/me/welcome-seen', { method: 'POST' });
  },
};

// "New since your last visit" (/me/visit). The server writes the visit
// time at most once per 5 minutes, so calling record() often is cheap.
export const visitApi = {
  // POST /me/visit -> VisitState (CSRF gated)
  record: (): Promise<VisitState> =>
    request<VisitState>('/me/visit', { method: 'POST' }),

  // POST /me/visit/mark-seen -> VisitState (CSRF gated)
  markSeen: (): Promise<VisitState> =>
    request<VisitState>('/me/visit/mark-seen', { method: 'POST' }),
};

// User profile API (/me/profile GET + PUT)
export const userProfileApi = {
  // GET /me/profile -> UserProfile
  get: (): Promise<UserProfile> => request<UserProfile>('/me/profile'),

  // PUT /me/profile -> UserProfile
  update: (input: UserProfileUpdateInput): Promise<UserProfile> =>
    request<UserProfile>('/me/profile', { method: 'PUT', body: input }),
};

// Admin API (admin console)
// All endpoints are admin-gated on the backend (require_admin + require_csrf
// on mutations). Never returns password fields.
export const adminApi = {
  // GET /admin/users
  listUsers: (): Promise<AdminUser[]> =>
    request<AdminUser[]>('/admin/users'),

  // POST /admin/users
  createUser: (input: AdminUserCreateInput): Promise<AdminUser> =>
    request<AdminUser>('/admin/users', { method: 'POST', body: input }),

  // PATCH /admin/users/{id}
  updateUser: (id: number, partial: AdminUserUpdateInput): Promise<AdminUser> =>
    request<AdminUser>('/admin/users/' + id, { method: 'PATCH', body: partial }),

  // DELETE /admin/users/{id} -> 204 or soft-delete message
  deleteUser: async (id: number): Promise<void> => {
    await request<unknown>('/admin/users/' + id, { method: 'DELETE' });
  },

  // POST /admin/users/{id}/reset-password -> temp_password shown once
  resetPassword: (id: number): Promise<AdminResetPasswordResponse> =>
    request<AdminResetPasswordResponse>('/admin/users/' + id + '/reset-password', {
      method: 'POST',
    }),

  // POST /admin/users/{id}/force-password-rotation -> 204
  forcePasswordRotation: async (id: number): Promise<void> => {
    await request<unknown>('/admin/users/' + id + '/force-password-rotation', {
      method: 'POST',
    });
  },

  // POST /admin/service-users -> a user that cannot sign in, owns tokens
  createServiceUser: (input: ServiceUserCreateInput): Promise<AdminUser> =>
    request<AdminUser>('/admin/service-users', { method: 'POST', body: input }),

  // GET /admin/api-tokens?user_id= -> token metadata, never the secret
  listUserApiTokens: (userId: number): Promise<ApiToken[]> =>
    request<ApiToken[]>('/admin/api-tokens', { params: { user_id: userId } }),

  // POST /admin/users/{id}/api-tokens -> plaintext shown once
  createUserApiToken: (
    userId: number,
    input: ApiTokenCreateInput
  ): Promise<ApiTokenCreated> =>
    request<ApiTokenCreated>('/admin/users/' + userId + '/api-tokens', {
      method: 'POST',
      body: input,
    }),

  // DELETE /admin/api-tokens/{id} -> 204
  revokeApiToken: async (tokenId: number): Promise<void> => {
    await request<unknown>('/admin/api-tokens/' + tokenId, { method: 'DELETE' });
  },

  // GET /admin/roles
  getRoles: (): Promise<RoleMap> => request<RoleMap>('/admin/roles'),

  // GET /admin/permissions
  getPermissions: (): Promise<PermissionMap> =>
    request<PermissionMap>('/admin/permissions'),

  // GET /admin/audit-log?...
  getAuditLog: (query: AuditLogQuery = {}): Promise<AuditLogResponse> =>
    request<AuditLogResponse>('/admin/audit-log', {
      params: {
        actor: query.actor,
        action: query.action,
        target_type: query.target_type,
        target_id: query.target_id,
        from_time: query.from_time,
        to_time: query.to_time,
        limit: query.limit,
        offset: query.offset,
      },
    }),

  // GET /admin/system
  getSystem: (): Promise<SystemSnapshot> =>
    request<SystemSnapshot>('/admin/system'),
};

// Network tools API
// All GET endpoints - authenticated users only.
export const toolsApi = {
  // GET /tools/dns?name=X&resolvers=...
  dns: (name: string, resolvers?: string): Promise<ToolsDnsResult[]> =>
    request<ToolsDnsResult[]>('/tools/dns', {
      params: { name, resolvers },
    }),

  // GET /tools/ping?target=X&count=4
  ping: (target: string, count?: number): Promise<ToolsPingResult> =>
    request<ToolsPingResult>('/tools/ping', {
      params: { target, count },
    }),

  // GET /tools/traceroute?target=X
  traceroute: (target: string): Promise<ToolsTracerouteHop[]> =>
    request<ToolsTracerouteHop[]>('/tools/traceroute', {
      params: { target },
    }),

  // GET /tools/port-scan?target=X&ports=22,80,443
  portScan: (target: string, ports: string): Promise<ToolsPortScanResult[]> =>
    request<ToolsPortScanResult[]>('/tools/port-scan', {
      params: { target, ports },
    }),

  // GET /tools/mtu?target=X
  mtu: (target: string): Promise<ToolsMtuResult> =>
    request<ToolsMtuResult>('/tools/mtu', {
      params: { target },
    }),

  // ---- Persistent async tool-run flow ----
  // The endpoints above are kept for sync probes from scripts/curl.
  // The flow below is what the SPA uses: POST a kickoff, store the
  // task_id, poll /tools/runs/{id} for completion. Navigating away
  // does NOT cancel the run; it lives in the tool_runs table.

  /** POST /tools/{kind}/runs -> 202 { task_id, started_at, status }. */
  kickoffRun: (
    kind: ToolKind,
    params: Record<string, unknown>
  ): Promise<ToolRunKickoff> =>
    request<ToolRunKickoff>(`/tools/${kind}/runs`, {
      method: 'POST',
      body: params,
    }),

  /** GET /tools/runs - current user's recent runs (newest first). */
  listRuns: (filters?: { limit?: number; kind?: ToolKind }): Promise<ToolRun[]> =>
    request<ToolRun[]>('/tools/runs', { params: filters }),

  /** GET /tools/runs/{id} - one run by id. */
  getRun: (id: number): Promise<ToolRun> =>
    request<ToolRun>(`/tools/runs/${id}`),
};

// Statistics tab API.
export const statsApi = {
  /** GET /stats/inventory?days=N */
  inventory: (days = 14): Promise<StatsInventory> =>
    request<StatsInventory>('/stats/inventory', { params: { days } }),

  /** GET /stats/switches */
  switches: (): Promise<StatsSwitches> =>
    request<StatsSwitches>('/stats/switches'),

  /** GET /stats/alerts?days=N */
  alerts: (days = 14): Promise<StatsAlerts> =>
    request<StatsAlerts>('/stats/alerts', { params: { days } }),
};

// DHCP sources API (admin-only on the backend).
export const dhcpSourceApi = {
  /** GET /dhcp/sources - list all sources, newest first. */
  list: (): Promise<DhcpSource[]> => request<DhcpSource[]>('/dhcp/sources'),

  /** GET /dhcp/sources/kinds - provider kinds the backend understands. */
  kinds: (): Promise<{ kinds: DhcpProviderKind[] }> =>
    request<{ kinds: DhcpProviderKind[] }>('/dhcp/sources/kinds'),

  /** POST /dhcp/sources - create a new source. */
  create: (input: DhcpSourceCreateInput): Promise<DhcpSource> =>
    request<DhcpSource>('/dhcp/sources', { method: 'POST', body: input }),

  /** PATCH /dhcp/sources/{id} - partial update. */
  update: (id: number, partial: DhcpSourceUpdateInput): Promise<DhcpSource> =>
    request<DhcpSource>(`/dhcp/sources/${id}`, { method: 'PATCH', body: partial }),

  /** DELETE /dhcp/sources/{id}. */
  remove: async (id: number): Promise<void> => {
    await request<unknown>(`/dhcp/sources/${id}`, { method: 'DELETE' });
  },

  /** POST /dhcp/sources/{id}/test - quick connectivity probe. */
  test: (id: number): Promise<DhcpSourceTestResult> =>
    request<DhcpSourceTestResult>(`/dhcp/sources/${id}/test`, { method: 'POST' }),

  /** POST /dhcp/sources/{id}/refresh - fetch + persist leases. */
  refresh: (id: number): Promise<{ leases_fetched: number; source: string }> =>
    request<{ leases_fetched: number; source: string }>(
      `/dhcp/sources/${id}/refresh`,
      { method: 'POST' },
    ),
};

// SSH host keys. Reading a switch's key needs switches:read; a DHCP source's
// key is admin-only. List, trust, forget and probe need ssh_host_keys:manage
// and send the CSRF header through request().
export const sshHostKeyApi = {
  /** GET /switches/{id}/ssh-host-key */
  getForSwitch: (switchId: number): Promise<SshHostKey> =>
    request<SshHostKey>(`/switches/${switchId}/ssh-host-key`),

  /** GET /dhcp/sources/{id}/ssh-host-key (422 when the source does not use SSH). */
  getForDhcpSource: (sourceId: number): Promise<SshHostKey> =>
    request<SshHostKey>(`/dhcp/sources/${sourceId}/ssh-host-key`),

  /** GET /ssh-host-keys?status=&host= */
  list: (
    filters: { status?: Exclude<SshHostKeyStatus, 'none' | 'not_applicable'>; host?: string } = {},
  ): Promise<SshHostKey[]> =>
    request<SshHostKey[]>('/ssh-host-keys', {
      params: { status: filters.status || undefined, host: filters.host || undefined },
    }),

  /**
   * POST /ssh-host-keys/{id}/trust. The fingerprint is the one the admin saw;
   * 409 code ssh_host_key_pending_changed when the pending key changed since.
   */
  trust: (keyId: number, fingerprint: string): Promise<SshHostKey> =>
    request<SshHostKey>(`/ssh-host-keys/${keyId}/trust`, {
      method: 'POST',
      body: { fingerprint_sha256: fingerprint },
    }),

  /** DELETE /ssh-host-keys/{id} (204). */
  forget: async (keyId: number): Promise<void> => {
    await request<unknown>(`/ssh-host-keys/${keyId}`, { method: 'DELETE' });
  },

  /** POST /switches/{id}/ssh-host-key/probe (504 timeout, 502 refused). */
  probeSwitch: (switchId: number): Promise<SshHostKeyProbeResult> =>
    request<SshHostKeyProbeResult>(`/switches/${switchId}/ssh-host-key/probe`, {
      method: 'POST',
    }),

  /** POST /dhcp/sources/{id}/ssh-host-key/probe */
  probeDhcpSource: (sourceId: number): Promise<SshHostKeyProbeResult> =>
    request<SshHostKeyProbeResult>(`/dhcp/sources/${sourceId}/ssh-host-key/probe`, {
      method: 'POST',
    }),
};

// Editable Dashboard layout API.
export const dashboardLayoutApi = {
  /** GET /me/dashboard-layout - null `layout` when user hasn't customised. */
  get: (): Promise<DashboardLayoutResponse> =>
    request<DashboardLayoutResponse>('/me/dashboard-layout'),

  /** PUT /me/dashboard-layout - upsert. */
  put: (layout: DashboardLayout): Promise<DashboardLayoutResponse> =>
    request<DashboardLayoutResponse>('/me/dashboard-layout', {
      method: 'PUT',
      body: layout,
    }),

  /** DELETE /me/dashboard-layout - reset to default. */
  reset: async (): Promise<void> => {
    await request<unknown>('/me/dashboard-layout', { method: 'DELETE' });
  },
};

// Log settings API
// Admin-only endpoints.
export const logSettingsApi = {
  // GET /admin/log-settings
  get: (): Promise<LogSettings> =>
    request<LogSettings>('/admin/log-settings'),

  // PATCH /admin/log-settings (admin+CSRF)
  update: (partial: LogSettingsInput): Promise<LogSettings> =>
    request<LogSettings>('/admin/log-settings', {
      method: 'PATCH',
      body: partial,
    }),
};

// Operator-tunable settings (/admin/settings). Admin only. Every value
// resolves database > env > default: a value saved here wins, and the env
// var is the start value. With NETMAPPER_SETTINGS_ENV_LOCK on (env_locked),
// env wins instead and a row with pinned_by_env is read-only.
export interface AdminSetting {
  key: string;
  group: string;
  label: string;
  help: string;
  type: 'int' | 'float' | 'bool' | 'str';
  // null only for a secret, whose value the API never returns.
  value: number | boolean | string | null;
  default: number | boolean | string | null;
  source: 'env' | 'database' | 'default';
  // True only when the lock is on and env_var is set.
  pinned_by_env: boolean;
  // env_var has a value (the start value).
  env_set?: boolean;
  // NETMAPPER_SETTINGS_ENV_LOCK is on.
  env_locked?: boolean;
  // Parsed env value of a plain setting; always null for a secret.
  env_value?: number | boolean | string | null;
  env_var: string;
  minimum: number | null;
  maximum: number | null;
  choices: string[] | null;
  restart_required: boolean;
  // Write-only secret (the metrics token): is_set says whether one is
  // configured, and an empty string clears it.
  secret?: boolean;
  is_set?: boolean | null;
}

export const adminSettingsApi = {
  // GET /admin/settings
  list: (): Promise<{ settings: AdminSetting[] }> =>
    request<{ settings: AdminSetting[] }>('/admin/settings'),

  // PUT /admin/settings (admin+CSRF). Partial map of key to new value;
  // all or nothing, so a 400 means nothing was written. null clears the
  // stored value (back to the .env value or the default).
  update: (
    values: Record<string, number | boolean | string | null>,
  ): Promise<{ settings: AdminSetting[] }> =>
    request<{ settings: AdminSetting[] }>('/admin/settings', {
      method: 'PUT',
      body: { values },
    }),
};

// DHCP leases API (/dhcp/leases)
// Auth required. Returns 503 when DHCP_KEA_URL is unset.
export const dhcpApi = {
  // GET /dhcp/leases?mac=&ip=&source=kea
  getLeases: (filters?: {
    mac?: string;
    ip?: string;
    source?: string;
  }): Promise<DhcpLease[]> =>
    request<DhcpLease[]>('/dhcp/leases', { params: filters }),

  // POST /dhcp/leases/refresh - admin+CSRF
  // Returns {leases_fetched: int}
  refresh: (): Promise<{ leases_fetched: number }> =>
    request<{ leases_fetched: number }>('/dhcp/leases/refresh', {
      method: 'POST',
    }),
};

// AI provider config API (/me/ai-configs)
// Per-user; not admin-gated. api_key never returned by GET responses.
export const aiConfigApi = {
  // GET /me/ai-configs
  list: (): Promise<UserAIConfig[]> =>
    request<UserAIConfig[]>('/me/ai-configs'),

  // POST /me/ai-configs (201)
  create: (input: AIConfigCreateInput): Promise<UserAIConfig> =>
    request<UserAIConfig>('/me/ai-configs', { method: 'POST', body: input }),

  // PATCH /me/ai-configs/{id}
  update: (id: number, partial: AIConfigPatchInput): Promise<UserAIConfig> =>
    request<UserAIConfig>(`/me/ai-configs/${id}`, {
      method: 'PATCH',
      body: partial,
    }),

  // DELETE /me/ai-configs/{id} -> 204
  delete: async (id: number): Promise<void> => {
    await request<unknown>(`/me/ai-configs/${id}`, { method: 'DELETE' });
  },

  // POST /me/ai-configs/{id}/test - verify the credential by
  // sending a one-shot "pong" probe to the provider.
  test: (id: number): Promise<AIConfigTestResponse> =>
    request<AIConfigTestResponse>(`/me/ai-configs/${id}/test`, { method: 'POST' }),
};

// Update-check API (/update-check)
// Auth required. `result` is null until the first check completes; admins
// also get the release details for the Updates page.
export const updateCheckApi = {
  // GET /update-check
  get: (): Promise<UpdateCheckResponse> => request<UpdateCheckResponse>('/update-check'),
  // POST /update-check/refresh - admin "Check now" (CSRF, short cooldown, audited)
  refresh: (): Promise<UpdateCheckResponse> =>
    request<UpdateCheckResponse>('/update-check/refresh', { method: 'POST' }),
};

// AI Chat conversation API (/me/ai-conversations)
// All endpoints are cookie+CSRF gated and user-scoped.
export const aiChatApi = {
  /** GET /me/ai-conversations?limit&offset - list conversations, newest-active first. */
  list: (opts?: { limit?: number; offset?: number }): Promise<AIConversationResponse[]> =>
    request<AIConversationResponse[]>('/me/ai-conversations', {
      params: {
        limit: opts?.limit,
        offset: opts?.offset,
      },
    }),

  /** POST /me/ai-conversations - create an empty conversation thread. */
  create: (body: { provider: AIProvider; model?: string }): Promise<AIConversationResponse> =>
    request<AIConversationResponse>('/me/ai-conversations', {
      method: 'POST',
      body,
    }),

  /** GET /me/ai-conversations/{id} - full conversation with all messages. */
  get: (id: number): Promise<AIConversationDetailResponse> =>
    request<AIConversationDetailResponse>(`/me/ai-conversations/${id}`),

  /** DELETE /me/ai-conversations/{id} -> 204 */
  delete: async (id: number): Promise<void> => {
    await request<unknown>(`/me/ai-conversations/${id}`, { method: 'DELETE' });
  },

  /** POST /me/ai-conversations/{id}/messages - send a user message; returns assistant reply. */
  postMessage: (id: number, content: string): Promise<AIMessageResponse> =>
    request<AIMessageResponse>(`/me/ai-conversations/${id}/messages`, {
      method: 'POST',
      body: { content },
    }),

  // ===========================================================
  // AI chat extras
  // ===========================================================

  /** GET /me/ai-conversations/search?q=&limit=N */
  search: (
    q: string,
    limit = 20,
  ): Promise<import('../types').AISearchHit[]> =>
    request<import('../types').AISearchHit[]>('/me/ai-conversations/search', {
      params: { q, limit },
    }),

  /**
   * GET /me/ai-conversations/{id}/export.html
   * Returns a self-contained HTML render. Caller triggers a browser download
   * (URL.createObjectURL + link click) so the operator can print-to-PDF.
   */
  exportHtml: async (id: number): Promise<Blob> => {
    const resp = await fetch(
      buildUrl(`/me/ai-conversations/${id}/export.html`),
      { credentials: 'include', headers: { Accept: 'text/html' } },
    );
    if (!resp.ok) {
      const text = await resp.text();
      throw new ApiError(
        `AI chat HTML export failed: ${resp.status}`,
        resp.status,
        text,
      );
    }
    return resp.blob();
  },

  /** POST /me/ai-conversations/{id}/pin- mark as pinned. CSRF. */
  pin: (id: number): Promise<AIConversationResponse> =>
    request<AIConversationResponse>(`/me/ai-conversations/${id}/pin`, {
      method: 'POST',
    }),

  /** POST /me/ai-conversations/{id}/unpin- clear the pin. CSRF. */
  unpin: (id: number): Promise<AIConversationResponse> =>
    request<AIConversationResponse>(`/me/ai-conversations/${id}/unpin`, {
      method: 'POST',
    }),
};

// ============================================================
// Shared API surfaces (prompt templates + cache stats)
// ============================================================

/**
 * AI prompt template library. Each user sees their own templates
 * plus all org-wide ones. Org-wide creation requires admin.
 */
export const aiPromptTemplateApi = {
  /** GET /ai/prompt-templates - own + org-wide, sorted by name. */
  list: (): Promise<import('../types').AiPromptTemplate[]> =>
    request<import('../types').AiPromptTemplate[]>('/ai/prompt-templates'),

  /** POST /ai/prompt-templates - 201 on success. CSRF. scope=org requires admin. */
  create: (
    body: import('../types').AiPromptTemplateInput,
  ): Promise<import('../types').AiPromptTemplate> =>
    request<import('../types').AiPromptTemplate>('/ai/prompt-templates', {
      method: 'POST',
      body,
    }),

  /** PUT /ai/prompt-templates/{id} - partial update. CSRF. */
  update: (
    id: number,
    body: import('../types').AiPromptTemplatePatch,
  ): Promise<import('../types').AiPromptTemplate> =>
    request<import('../types').AiPromptTemplate>(
      `/ai/prompt-templates/${id}`,
      { method: 'PUT', body },
    ),

  /** DELETE /ai/prompt-templates/{id} - 204. CSRF. */
  remove: async (id: number): Promise<void> => {
    await request<unknown>(`/ai/prompt-templates/${id}`, { method: 'DELETE' });
  },
};

/** AI provider response cache stats. Admin-gated. */
export const aiCacheApi = {
  /** GET /admin/ai-cache/stats */
  stats: (): Promise<import('../types').AiCacheStats> =>
    request<import('../types').AiCacheStats>('/admin/ai-cache/stats'),
};

// 2FA TOTP API (GET/POST /me/2fa/*)
// All mutating endpoints require CSRF (gated by require_csrf on the backend).
export const twoFactorApi = {
  /** GET /me/2fa/status - returns enabled/verified_at/backup_codes_remaining. */
  status: (): Promise<TwoFactorStatus> =>
    request<TwoFactorStatus>('/me/2fa/status'),

  /** POST /me/2fa/setup - generates secret + provisioning_uri + 10 backup codes.
   *  Needs the current password, and the current TOTP code when 2FA is
   *  already on (400 when either is wrong). Stores the new secret as
   *  pending; nothing changes until /me/2fa/verify succeeds. */
  setup: (password: string, code?: string): Promise<TwoFactorSetupResponse> =>
    request<TwoFactorSetupResponse>('/me/2fa/setup', {
      method: 'POST',
      body: code ? { password, code } : { password },
    }),

  /** POST /me/2fa/verify - activates 2FA when the submitted TOTP code matches.
   *  Returns {enabled: true} on success. */
  verify: (code: string): Promise<{ enabled: true }> =>
    request<{ enabled: true }>('/me/2fa/verify', {
      method: 'POST',
      body: { code },
    }),

  /** POST /me/2fa/disable - deactivates 2FA. Needs the password (401 when
   *  wrong) and the current TOTP code or a backup code (400 when missing or
   *  wrong). Returns {disabled: true}. */
  disable: (password: string, code: string): Promise<{ disabled: true }> =>
    request<{ disabled: true }>('/me/2fa/disable', {
      method: 'POST',
      body: { password, code },
    }),

  /** POST /me/2fa/regenerate-backup-codes - invalidates all old codes and
   *  generates a fresh set of 10. Needs the password (401 when wrong) and
   *  the current TOTP code or a backup code (400 when missing or wrong). */
  regenerateBackupCodes: (
    password: string,
    code: string
  ): Promise<TwoFactorBackupCodesResponse> =>
    request<TwoFactorBackupCodesResponse>('/me/2fa/regenerate-backup-codes', {
      method: 'POST',
      body: { password, code },
    }),
};

// TOTP login second step.
// When POST /auth/login/json returns login_state="totp_required" the caller
// should present the totp_token + the user's 6-digit code here.
export const totpLoginApi = {
  /** POST /auth/login/totp - completes the TOTP login and sets the access cookie. */
  complete: (totp_token: string, code: string): Promise<TokenResponse> =>
    request<TokenResponse>('/auth/login/totp', {
      method: 'POST',
      body: { totp_token, code },
    }),
};

// Bootstrap status (first-run onboarding heuristic).
// Derives setup-completion state from existing API calls. No dedicated
// backend endpoint is required - we call the existing list APIs and check
// counts. All calls are fire-and-settle; a single failure returns false for
// that step (non-fatal). The first-run guide reads it.
export const bootstrapApi = {
  /**
   * Returns BootstrapStatus by calling /switches, /scan-history (newest
   * row only), /notification-channels and /scan-schedules in parallel.
   * Each step reports true when the corresponding list is non-empty. A
   * scan counts as run when the history has a row or a switch has a
   * last-scan time. Network errors per-step return false for that step
   * (non-fatal so the guide still renders).
   */
  getStatus: async (): Promise<BootstrapStatus> => {
    const [switches, history, channels, schedules] = await Promise.all([
      request<Switch[]>('/switches').catch(() => [] as Switch[]),
      request<unknown[]>('/scan-history', { params: { limit: 1 } }).catch(() => [] as unknown[]),
      request<NotificationChannel[]>('/notification-channels').catch(() => [] as NotificationChannel[]),
      request<ScanSchedule[]>('/scan-schedules').catch(() => [] as ScanSchedule[]),
    ]);
    return {
      has_switch: switches.length > 0,
      has_scan: history.length > 0 || switches.some((s) => Boolean(s.last_scan)),
      has_notification_channel: channels.length > 0,
      has_scan_schedule: schedules.length > 0,
    };
  },
};

// Sample alert rules bulk-create.
// Called once during the first-run wizard step 5. Each rule is created
// independently; a 409 (already exists) is swallowed so re-running the
// wizard never fails. Other errors are surfaced to the caller.
//
// The three starter rules below cover the most common real-world alert
// conditions without requiring the user to know the exact condition syntax.
// Each type must be one the backend evaluator supports (see
// pages/alertRuleTypes.ts); the API rejects other types with 422.
//   1. switch.unreachable - fires when NETMapper cannot connect to a switch.
//   2. scan.failed        - fires when a scan fails for every switch.
//   3. device.new with vendor null - fires for a new device with no known vendor.
// A sudden growth in device count is reported by anomaly detection
// (device_count_spike), not by an alert rule.
export const sampleAlertRulesApi = {
  createStarters: async (): Promise<{ created: number; skipped: number }> => {
    const STARTER_RULES: AlertRuleInput[] = [
      {
        name: 'Switch unreachable',
        alert_type: 'switch.unreachable',
        severity: 'critical',
        description: 'Fires when NETMapper cannot connect to a switch during a scan.',
        is_active: true,
        notification_channel_ids: [],
        conditions: null,
      },
      {
        name: 'Scan failure',
        alert_type: 'scan.failed',
        severity: 'warning',
        description: 'Fires when a scan fails for every switch or stops with an error.',
        is_active: true,
        notification_channel_ids: [],
        conditions: null,
      },
      {
        name: 'New device with unknown vendor',
        alert_type: 'device.new',
        severity: 'warning',
        description: 'Fires when a new device appears whose vendor is not known.',
        is_active: true,
        notification_channel_ids: [],
        conditions: { vendor: null },
      },
    ];

    let created = 0;
    let skipped = 0;
    for (const rule of STARTER_RULES) {
      try {
        await request<AlertRule>('/alert-rules', { method: 'POST', body: rule });
        created += 1;
      } catch (err) {
        if (err instanceof ApiError && err.status === 409) {
          skipped += 1;
        } else {
          throw err;
        }
      }
    }
    return { created, skipped };
  },
};

// Retired Assets API
// All endpoints are admin-gated + CSRF-gated on the backend.
export const retiredAssetsApi = {
  /** GET /admin/retired-assets - list all retired switches and devices. */
  list: (): Promise<RetiredAsset[]> =>
    request<RetiredAsset[]>('/admin/retired-assets'),

  /** POST /switches/{id}/unretire - clear retired_at, restoring the switch to active. */
  unretireSwitch: async (id: number): Promise<void> => {
    await request<unknown>(`/switches/${id}/unretire`, { method: 'POST' });
  },

  /** POST /devices/{id}/unretire - clear retired_at, restoring the device to active. */
  unretireDevice: async (id: number): Promise<void> => {
    await request<unknown>(`/devices/${id}/unretire`, { method: 'POST' });
  },
};

// Anomaly detection API
// POST endpoint is admin + CSRF gated; GET /alerts filters by alert_type.
export const anomalyApi = {
  /**
   * POST /admin/anomaly/scan - run all anomaly detectors and create Alert
   * rows for findings. Admin + CSRF required.
   */
  scan: (): Promise<AnomalyScanResult> =>
    request<AnomalyScanResult>('/admin/anomaly/scan', { method: 'POST' }),

  /**
   * GET /alerts?alert_type=anomaly&limit=N - fetch anomaly-type alerts.
   * Reuses the existing alertApi.getAll() signature but scoped here for
   * clarity.
   */
  getAlerts: (limit = 50): Promise<AppAlert[]> =>
    request<AppAlert[]>('/alerts', {
      params: { alert_type: 'anomaly', limit },
    }),
};

// Telemetry settings API
export const telemetryApi = {
  /** GET /me/telemetry-status - returns the current user's telemetry preferences. */
  getStatus: (): Promise<TelemetryStatus> =>
    request<TelemetryStatus>('/me/telemetry-status'),

  /** POST /me/telemetry-status - update one or both toggle values. CSRF required. */
  updateStatus: (patch: TelemetryStatusPatch): Promise<TelemetryStatus> =>
    request<TelemetryStatus>('/me/telemetry-status', {
      method: 'POST',
      body: patch,
    }),

  /** POST /admin/telemetry/send - manually trigger anonymous stats send. Admin + CSRF. */
  adminSend: (): Promise<TelemetrySendResult> =>
    request<TelemetrySendResult>('/admin/telemetry/send', { method: 'POST' }),

  /** GET /admin/telemetry - installation-wide anonymous statistics switch. Admin. */
  adminGet: (): Promise<AdminTelemetryStatus> =>
    request<AdminTelemetryStatus>('/admin/telemetry'),

  /**
   * PUT /admin/telemetry - turn installation-wide anonymous statistics on or off.
   * null clears the saved value, so NETMAPPER_TELEMETRY_ENABLED or the default
   * applies again. Admin + CSRF. Throws ApiError 409 when
   * NETMAPPER_SETTINGS_ENV_LOCK is on and NETMAPPER_TELEMETRY_ENABLED is set.
   */
  adminSet: (enabled: boolean | null): Promise<AdminTelemetryStatus> =>
    request<AdminTelemetryStatus>('/admin/telemetry', {
      method: 'PUT',
      body: { telemetry_enabled: enabled },
    }),
};

// Legal document API
export const legalApi = {
  /** GET /legal/documents - list active docs. Auth required. */
  list: (): Promise<LegalDocumentSummary[]> =>
    request<LegalDocumentSummary[]>('/legal/documents'),

  /** GET /legal/documents/{slug} - full document including body_md. Auth required. */
  get: (slug: string): Promise<LegalDocument> =>
    request<LegalDocument>(`/legal/documents/${slug}`),

  /** GET /me/legal/pending - docs not yet accepted at current version. Auth. */
  pending: (): Promise<LegalDocumentSummary[]> =>
    request<LegalDocumentSummary[]>('/me/legal/pending'),

  /** POST /me/legal/accept - record acceptance. body must include version. Auth + CSRF. */
  accept: (document_id: number, version: string): Promise<void> =>
    request<void>('/me/legal/accept', {
      method: 'POST',
      body: { document_id, version },
    }),

  /** GET /admin/legal/acceptances?document_id=N - admin view. */
  acceptances: (document_id?: number): Promise<LegalAcceptanceRecord[]> =>
    request<LegalAcceptanceRecord[]>(
      `/admin/legal/acceptances${document_id != null ? `?document_id=${document_id}` : ''}`
    ),

  /** PUT /admin/legal/documents/{id} - update body_md + version. Admin + CSRF. */
  updateDocument: (id: number, body: { body_md: string; version: string }): Promise<LegalDocument> =>
    request<LegalDocument>(`/admin/legal/documents/${id}`, {
      method: 'PUT',
      body,
    }),

  /** POST /admin/legal/documents - create new document. Admin + CSRF. 201. */
  createDocument: (body: { slug: string; title: string; body_md: string; version: string }): Promise<LegalDocument> =>
    request<LegalDocument>('/admin/legal/documents', {
      method: 'POST',
      body,
    }),
};

// Audit log recent helper.
// Reuses the existing adminApi.getAuditLog but exposes a convenience
// wrapper that returns just the rows array (not the envelope) for the
// Dashboard activity feed.
export const auditLogApi = {
  /** GET /admin/audit-log?limit=N - returns the rows array. Admin-only. */
  recent: (limit = 20): Promise<import('../types').AuditLogRow[]> =>
    adminApi.getAuditLog({ limit }).then((r) => r.rows),

  /** GET /admin/audit-log/retention - retention config + last-prune metadata. Admin-only. */
  getRetention: (): Promise<AuditRetentionInfo> =>
    request<AuditRetentionInfo>('/admin/audit-log/retention'),

  /** POST /admin/audit-log/prune-now - immediately prune rows beyond retention window. Admin + CSRF. */
  pruneNow: (): Promise<AuditPruneResponse> =>
    request<AuditPruneResponse>('/admin/audit-log/prune-now', { method: 'POST' }),
};

// Advanced RBAC API
// All endpoints are admin-gated + CSRF-gated on mutations.
// GET /admin/rbac/permissions -> RbacPermission[]
// GET /admin/rbac/roles       -> RbacRole[]
// POST /admin/rbac/roles      -> RbacRole (201)
// PUT /admin/rbac/roles/{id}  -> RbacRole
// DELETE /admin/rbac/roles/{id} -> 204-ish
// POST /admin/users/{user_id}/role -> AdminUser
export const rbacApi = {
  permissions: (): Promise<RbacPermission[]> =>
    request<RbacPermission[]>('/admin/rbac/permissions'),

  roles: (): Promise<RbacRole[]> =>
    request<RbacRole[]>('/admin/rbac/roles'),

  createRole: (data: {
    name: string;
    description: string;
    permission_keys: string[];
  }): Promise<RbacRole> =>
    request<RbacRole>('/admin/rbac/roles', { method: 'POST', body: data }),

  updateRole: (
    id: number,
    data: { name?: string; description?: string; permission_keys?: string[] }
  ): Promise<RbacRole> =>
    request<RbacRole>(`/admin/rbac/roles/${id}`, { method: 'PUT', body: data }),

  deleteRole: async (id: number): Promise<void> => {
    await request<unknown>(`/admin/rbac/roles/${id}`, { method: 'DELETE' });
  },

  assignRoleToUser: (userId: number, roleId: number): Promise<AdminUser> =>
    request<AdminUser>(`/admin/users/${userId}/role`, {
      method: 'POST',
      body: { role_id: roleId },
    }),
};

// Organization profile API
// GET/PUT /organization (auth required), POST/DELETE /organization/logo (admin+CSRF).
// GET /organization/logo serves bytes with no auth; we reference it via img src
// directly rather than going through request().
export const organizationApi = {
  /** GET /organization - returns the org profile. Auth required. */
  get: (): Promise<OrganizationProfile> =>
    request<OrganizationProfile>('/organization'),

  /** PUT /organization - update mutable org fields. Admin + CSRF. */
  update: (body: OrganizationUpdate): Promise<OrganizationProfile> =>
    request<OrganizationProfile>('/organization', { method: 'PUT', body }),

  /** POST /organization/logo - multipart upload (admin + CSRF, max 200 KB, PNG/SVG). */
  uploadLogo: async (file: File): Promise<OrganizationProfile> => {
    const csrf = getCsrfToken();
    const formData = new FormData();
    formData.append('file', file);
    const headers: Record<string, string> = {};
    if (csrf) headers['X-CSRF-Token'] = csrf;

    const response = await fetch(`${API_BASE_URL}/organization/logo`, {
      method: 'POST',
      headers,
      body: formData,
      credentials: 'include',
    });
    if (!response.ok) {
      let parsed: unknown = null;
      try { parsed = await response.json(); } catch { /* no body */ }
      const msg =
        parsed && typeof parsed === 'object' && 'detail' in parsed
          ? String((parsed as { detail: unknown }).detail)
          : `Logo upload failed (${response.status})`;
      throw new ApiError(msg, response.status, parsed);
    }
    return response.json() as Promise<OrganizationProfile>;
  },

  /** DELETE /organization/logo - remove stored logo. Admin + CSRF. */
  clearLogo: async (): Promise<void> => {
    await request<unknown>('/organization/logo', { method: 'DELETE' });
  },
};

// Per-switch port detail API
// GET /switches/{id}/ports -> PortEntry[] (requires switches:read permission).
export const switchesApi = {
  /** GET /switches/{id}/ports - returns cached or live-polled SNMP port entries. */
  getPorts: (switchId: number): Promise<PortEntry[]> =>
    request<PortEntry[]>(`/switches/${switchId}/ports`),
};

// VLAN ARP source priority API
// All endpoints are admin-gated + CSRF-gated on mutations.
// GET /admin/vlan-arp-priority -> VlanArpPriority[]
// POST /admin/vlan-arp-priority body: VlanArpPriorityCreate -> VlanArpPriority (201)
// DELETE /admin/vlan-arp-priority/{rule_id} -> 204
export const vlanArpPriorityApi = {
  /** GET /admin/vlan-arp-priority - list all rules ordered by vlan_id + priority. Admin. */
  list: (): Promise<VlanArpPriority[]> =>
    request<VlanArpPriority[]>('/admin/vlan-arp-priority'),

  /** POST /admin/vlan-arp-priority - create a new rule. Admin + CSRF. 201. */
  create: (body: VlanArpPriorityCreate): Promise<VlanArpPriority> =>
    request<VlanArpPriority>('/admin/vlan-arp-priority', {
      method: 'POST',
      body,
    }),

  /** DELETE /admin/vlan-arp-priority/{rule_id} - 204 on success. Admin + CSRF. */
  delete: async (ruleId: number): Promise<void> => {
    await request<unknown>(`/admin/vlan-arp-priority/${ruleId}`, {
      method: 'DELETE',
    });
  },
};

// ============================================================
// Operator UI for organization security, operations and compliance features
// ============================================================

/**
 * Maintenance windows admin API. Backend CRUD under
 * /admin/organization/maintenance-windows. All endpoints admin-only;
 * mutations require CSRF.
 */
export const maintenanceWindowsApi = {
  /** GET /admin/organization/maintenance-windows - list ordered by starts_at asc. */
  list: (): Promise<import('../types').MaintenanceWindow[]> =>
    request<import('../types').MaintenanceWindow[]>(
      '/admin/organization/maintenance-windows',
    ),

  /** GET /admin/organization/maintenance-windows/active - currently-active windows. */
  active: (): Promise<import('../types').MaintenanceWindow[]> =>
    request<import('../types').MaintenanceWindow[]>(
      '/admin/organization/maintenance-windows/active',
    ),

  /** POST /admin/organization/maintenance-windows - 201 on success. Admin + CSRF. */
  create: (
    body: import('../types').MaintenanceWindowInput,
  ): Promise<import('../types').MaintenanceWindow> =>
    request<import('../types').MaintenanceWindow>(
      '/admin/organization/maintenance-windows',
      { method: 'POST', body },
    ),

  /** PUT /admin/organization/maintenance-windows/{id} - full replace. Admin + CSRF. */
  update: (
    id: number,
    body: import('../types').MaintenanceWindowInput,
  ): Promise<import('../types').MaintenanceWindow> =>
    request<import('../types').MaintenanceWindow>(
      `/admin/organization/maintenance-windows/${id}`,
      { method: 'PUT', body },
    ),

  /** DELETE /admin/organization/maintenance-windows/{id} - 204. Admin + CSRF. */
  remove: async (id: number): Promise<void> => {
    await request<unknown>(
      `/admin/organization/maintenance-windows/${id}`,
      { method: 'DELETE' },
    );
  },
};

/**
 * Webhook signing-key rotation actions. Rotation itself is the
 * existing PATCH /admin/organization (set org_webhook_secret to the new
 * value; the old value automatically slides into org_webhook_secret_prev).
 * This API surface adds the final "revoke previous" action.
 */
export const orgWebhookSecretApi = {
  /**
   * POST /admin/organization/webhook-secret/revoke-previous - clears
   * org_webhook_secret_prev. Idempotent. Admin + CSRF. Returns the
   * updated org settings.
   */
  revokePrevious: (): Promise<unknown> =>
    request<unknown>(
      '/admin/organization/webhook-secret/revoke-previous',
      { method: 'POST' },
    ),
};

/**
 * Audit-log export with filters. Reuses the existing list
 * endpoint's filter shape so the UI can pass the same params for
 * "view" and "download".
 *
 * Returns a Blob; the caller is responsible for triggering the browser
 * download (URL.createObjectURL + a link click).
 */
export const auditLogExportApi = {
  download: async (
    filters: import('../types').AuditLogExportFilters,
  ): Promise<Blob> => {
    const params = new URLSearchParams();
    if (filters.format) params.set('format', filters.format);
    if (filters.since) params.set('since', filters.since);
    if (filters.until) params.set('until', filters.until);
    if (filters.action) params.set('action', filters.action);
    if (filters.actor_id != null)
      params.set('actor_id', String(filters.actor_id));
    if (filters.actor_username)
      params.set('actor_username', filters.actor_username);
    if (filters.target_type) params.set('target_type', filters.target_type);
    if (filters.target_id) params.set('target_id', filters.target_id);
    const qs = params.toString();
    const url = `/admin/audit-log/export${qs ? `?${qs}` : ''}`;
    // Bypass request<T>(): we need the raw Blob, not JSON parsing.
    const resp = await fetch(buildUrl(url), {
      credentials: 'include',
      headers: {
        Accept: '*/*',
      },
    });
    if (!resp.ok) {
      const text = await resp.text();
      throw new ApiError(`audit-log export failed: ${resp.status}`, resp.status, text);
    }
    return resp.blob();
  },
};

/**
 * Compliance evidence report export. Returns HTML by default
 * (suitable for browser print-to-PDF) or JSON.
 */
export const complianceApi = {
  /** GET /admin/compliance/export?format=json - structured report. */
  json: (days?: number): Promise<import('../types').ComplianceReportJson> => {
    const qs = new URLSearchParams({ format: 'json' });
    if (days != null) qs.set('days', String(days));
    return request<import('../types').ComplianceReportJson>(
      `/admin/compliance/export?${qs}`,
    );
  },

  /**
   * GET /admin/compliance/export?format=html - self-contained HTML
   * report. Caller turns the Blob into a download (printable to PDF).
   */
  downloadHtml: async (days?: number): Promise<Blob> => {
    const qs = new URLSearchParams({ format: 'html' });
    if (days != null) qs.set('days', String(days));
    const resp = await fetch(buildUrl(`/admin/compliance/export?${qs}`), {
      credentials: 'include',
      headers: { Accept: 'text/html' },
    });
    if (!resp.ok) {
      const text = await resp.text();
      throw new ApiError(
        `compliance export failed: ${resp.status}`,
        resp.status,
        text,
      );
    }
    return resp.blob();
  },
};

/**
 * Alert-rule dry-run. POST without side effects: predicts which
 * notification channels would fire for the given rule and why each
 * suppressed channel was blocked.
 */
export const alertRuleDryRunApi = {
  /** POST /alert-rules/{rule_id}/dry-run - read-only predictive. */
  run: (
    ruleId: number,
  ): Promise<import('../types').AlertRuleDryRunResponse> =>
    request<import('../types').AlertRuleDryRunResponse>(
      `/alert-rules/${ruleId}/dry-run`,
      { method: 'POST' },
    ),
};

// ============================================================
// Discovery + inventory features
// ============================================================

/**
 * Scan diff. Read-only; devices:read permission gate.
 */
export const scanDiffApi = {
  /** GET /scans/{a}/diff/{b} - added / removed / moved devices. */
  diff: (
    scanIdA: number,
    scanIdB: number,
  ): Promise<import('../types').ScanDiffResponse> =>
    request<import('../types').ScanDiffResponse>(
      `/scans/${scanIdA}/diff/${scanIdB}`,
    ),
};

/**
 * Bulk tag operations on devices. devices:write + CSRF.
 * Tags are validated server-side against ^[a-zA-Z0-9_-]{1,40}$; pass
 * the user's input through unchanged and let the backend 422 reject
 * bad ones with a useful detail string.
 */
export const deviceBulkTagApi = {
  bulkTag: (
    body: import('../types').DevicesBulkTagInput,
  ): Promise<import('../types').DevicesBulkTagResponse> =>
    request<import('../types').DevicesBulkTagResponse>(
      '/devices/bulk-tag',
      { method: 'POST', body },
    ),
};

/**
 * Smart device categorisation. devices:write + CSRF on mutations.
 */
export const deviceKindApi = {
  /** POST /devices/{id}/classify - run the heuristic on a single device. */
  classifyOne: (deviceId: number): Promise<import('../types').Device> =>
    request<import('../types').Device>(
      `/devices/${deviceId}/classify`,
      { method: 'POST' },
    ),

  /** POST /devices/classify-all - classify every device with device_kind=null. */
  classifyAll: (): Promise<import('../types').DevicesClassifyAllResponse> =>
    request<import('../types').DevicesClassifyAllResponse>(
      '/devices/classify-all',
      { method: 'POST' },
    ),

  /** PATCH /devices/{id}/kind - operator override; null clears. */
  override: (
    deviceId: number,
    deviceKind: import('../types').DeviceKind | null,
  ): Promise<import('../types').Device> =>
    request<import('../types').Device>(
      `/devices/${deviceId}/kind`,
      { method: 'PATCH', body: { device_kind: deviceKind } },
    ),
};

/**
 * Per-switch credential rotation tracking. switches:write + CSRF.
 */
export const switchRotationApi = {
  /** POST /switches/{id}/mark-rotated - records the rotation event now. */
  markRotated: (switchId: number): Promise<import('../types').Switch> =>
    request<import('../types').Switch>(
      `/switches/${switchId}/mark-rotated`,
      { method: 'POST' },
    ),

  /** POST /switches/bulk-mark-rotated - batch variant. */
  bulkMarkRotated: (
    body: import('../types').SwitchesBulkRotateInput,
  ): Promise<import('../types').SwitchesBulkRotateResponse> =>
    request<import('../types').SwitchesBulkRotateResponse>(
      '/switches/bulk-mark-rotated',
      { method: 'POST', body },
    ),
};

/**
 * SSH profile: the global default (switches:read) and the bulk change
 * (switches:write + CSRF). The default itself is changed in the admin
 * settings (ssh_profile_default).
 */
export const switchSshProfileApi = {
  /** GET /switches/ssh-profile - global default and allowed device types. */
  getDefaults: (): Promise<import('../types').SshProfileDefaults> =>
    request<import('../types').SshProfileDefaults>('/switches/ssh-profile'),

  /** POST /switches/ssh-profile - set the profile of several switches. */
  bulkSet: (
    body: import('../types').BulkSshProfileInput,
  ): Promise<import('../types').BulkSshProfileResponse> =>
    request<import('../types').BulkSshProfileResponse>('/switches/ssh-profile', {
      method: 'POST',
      body,
    }),
};

/**
 * Per-switch port history + (placeholder) port traffic.
 * Both gated by switches:read.
 */
export const switchPortHistoryApi = {
  /** GET /switches/{id}/port-history?limit=N - newest-first. */
  list: (
    switchId: number,
    limit = 200,
  ): Promise<import('../types').PortHistoryRow[]> =>
    request<import('../types').PortHistoryRow[]>(
      `/switches/${switchId}/port-history?limit=${limit}`,
    ),

  /**
   * GET /switches/{id}/port-traffic - currently returns 501 from the
   * backend; the endpoint shape is locked in so the frontend can render
   * a "coming soon" panel and switch to a real chart when the
   * port_samples table lands. The wrapper rethrows so the caller can
   * surface the 501 in the UI.
   */
  traffic: (switchId: number, hours = 24): Promise<unknown> =>
    request<unknown>(
      `/switches/${switchId}/port-traffic?hours=${hours}`,
    ),
};

export const extensionApi = {
  // GET /extensions - the extensions that are on and loaded. Any signed-in user.
  getEnabledExtensions: (): Promise<EnabledExtensionList> =>
    request<EnabledExtensionList>('/extensions'),

  // GET /admin/extensions - every installed or known extension. Admin only.
  listExtensions: (): Promise<ExtensionInfoList> =>
    request<ExtensionInfoList>('/admin/extensions'),

  // POST /admin/extensions/{id}/enable - admin + CSRF. Acts at the next restart.
  // 409 code extension_enable_refused, with the reason in `detail`.
  enableExtension: (id: string): Promise<ExtensionInfo> =>
    request<ExtensionInfo>(`/admin/extensions/${encodeURIComponent(id)}/enable`, {
      method: 'POST',
    }),

  // POST /admin/extensions/{id}/disable - admin + CSRF. Acts at once.
  // 409 code extension_disable_refused, with the reason in `detail`.
  disableExtension: (id: string): Promise<ExtensionInfo> =>
    request<ExtensionInfo>(`/admin/extensions/${encodeURIComponent(id)}/disable`, {
      method: 'POST',
    }),
};

// Exported for tests that need to override fetch or assert on requests.
export const __internal = { request, buildUrl };
