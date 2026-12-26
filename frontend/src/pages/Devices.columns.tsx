// Column definitions for the Devices DataGrid.
// Extracted from Devices.tsx to reduce re-render surface.
//
// makeDeviceColumns() returns a GridColDef<Device>[] array.
// Callbacks that originate in page state are passed in as arguments so the
// factory is pure (no module-level mutable state) and the page can
// memoize the result with useMemo.

import React from 'react';
import {
  Box,
  Chip,
  IconButton,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  CheckCircle as ActiveIcon,
  Cancel as InactiveIcon,
  History as HistoryIcon,
  Delete as DeleteIcon,
  Computer as ComputerIcon,
  Print as PrintIcon,
  Tv as TvIcon,
  Router as RouterIcon,
  Category as CategoryIcon,
  Dns as DhcpIcon,
} from '@mui/icons-material';
import type { GridColDef } from '@mui/x-data-grid';
import { formatDistanceToNow } from 'date-fns';
import { TruncatedCell } from '../components/TruncatedCell';
import { DeviceTagsChip } from '../components/DeviceTagsChip';
import { DeviceKindChip } from '../components/DeviceKindChip';
import type { Device } from '../types';
import { StatusChip } from '../components/StatusChip';
import { NewMark } from '../components/NewMark';
import { MONO_CLASS } from '../theme/tokens';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

export type TagMap = Record<string, string[]>;

/** Columns the Devices grid starts with hidden (the column menu shows them). */
export const DEVICE_HIDDEN_COLUMNS: Record<string, boolean> = { os_version: false };

/** Return a small icon element for the device os_family value.
 * Implemented as a plain function (not a named component) so the column
 * factory file does not mix named component exports with non-component
 * exports (react-refresh/only-export-components).
 */
function osFamilyIcon(family?: string | null): React.ReactElement | null {
  const f = (family ?? '').toLowerCase();
  if (f.includes('printer') || f.includes('print')) return <PrintIcon fontSize="small" sx={{ mr: 0.5, color: 'text.secondary' }} />;
  if (f.includes('tv') || f.includes('media') || f.includes('display')) return <TvIcon fontSize="small" sx={{ mr: 0.5, color: 'text.secondary' }} />;
  if (f.includes('router') || f.includes('switch') || f.includes('network')) return <RouterIcon fontSize="small" sx={{ mr: 0.5, color: 'text.secondary' }} />;
  if (f.includes('workstation') || f.includes('desktop') || f.includes('laptop') || f.includes('server')) return <ComputerIcon fontSize="small" sx={{ mr: 0.5, color: 'text.secondary' }} />;
  if (!f) return null;
  return <CategoryIcon fontSize="small" sx={{ mr: 0.5, color: 'text.secondary' }} />;
}

type ChipColor = 'default' | 'primary' | 'secondary' | 'success' | 'info' | 'warning';
export const OS_FAMILY_LABEL: Record<string, { label: string; color: ChipColor }> = {
  windows: { label: 'Windows', color: 'info' },
  macos: { label: 'macOS', color: 'secondary' },
  linux: { label: 'Linux', color: 'success' },
  ios: { label: 'iOS', color: 'secondary' },
  android: { label: 'Android', color: 'warning' },
  embedded: { label: 'Embedded', color: 'default' },
  unknown: { label: 'Unknown', color: 'default' },
};

// ---------------------------------------------------------------------------
// Column factory
// ---------------------------------------------------------------------------

export interface DeviceColumnCallbacks {
  onDelete: (id: number) => void;
  onViewHistory: (device: Device) => void;
  onNavigate?: (page: string, params?: Record<string, string>) => void;
  onKindMenuOpen: (anchor: HTMLElement, device: Device) => void;
  tagMap: TagMap;
  /**
   * False drops the Delete column and makes the Kind chip read-only
   * (no `devices:write`). Defaults to true.
   */
  canWrite?: boolean;
  /**
   * True when a timestamp is after the user's previous visit. When given,
   * the MAC column shows a "New" mark on devices first seen since then.
   */
  isNew?: (timestamp: string | null | undefined) => boolean;
}

export function makeDeviceColumns(cb: DeviceColumnCallbacks): GridColDef<Device>[] {
  let columns = buildDeviceColumns(cb);
  if (cb.canWrite === false) columns = columns.filter((c) => c.field !== 'actions');
  const { isNew } = cb;
  if (!isNew) return columns;
  return columns.map((c) => {
    const render = c.renderCell;
    if (c.field !== 'mac_address' || !render) return c;
    return {
      ...c,
      width: (c.width ?? 180) + 48,
      renderCell: (params) => (
        <Box sx={{ display: 'flex', alignItems: 'center', height: '100%', minWidth: 0 }}>
          <Box sx={{ minWidth: 0 }}>{render(params)}</Box>
          {isNew((params.row as Device).first_seen) && <NewMark />}
        </Box>
      ),
    };
  });
}

function buildDeviceColumns(cb: DeviceColumnCallbacks): GridColDef<Device>[] {
  const { onDelete, onViewHistory, onNavigate, onKindMenuOpen, tagMap, canWrite = true } = cb;

  return [
    {
      // Reachability-derived status chip. Distinct from
      // is_active ("marked offline by scan"): visualised so the operator
      // can tell online / warning (stale) / offline / unknown at a
      // glance without hovering.
      field: 'status',
      headerName: 'Status',
      width: 110,
      renderCell: (params) => (
        <StatusChip status={(params.row as Device).status} dense />
      ),
    },
    {
      field: 'is_active',
      headerName: 'Enabled',
      width: 90,
      renderCell: (params) => (
        <Chip
          icon={params.value ? <ActiveIcon /> : <InactiveIcon />}
          label={params.value ? 'Yes' : 'No'}
          color={params.value ? 'success' : 'default'}
          size="small"
        />
      ),
    },
    {
      field: 'mac_address',
      headerName: 'MAC Address',
      width: 180,
      filterable: true,
      renderCell: (params) => {
        const row: Device = params.row;
        const familyKey = (row.os_family || 'unknown').toLowerCase();
        const familyLabel = OS_FAMILY_LABEL[familyKey]?.label || 'Unknown';
        const previewContent = (
          <Box sx={{ p: 0.5, maxWidth: 280 }}>
            <Typography
              variant="caption"
              gutterBottom
              sx={{
                typography: 'mono',
                display: "block",
                fontWeight: 700
              }}>
              {row.mac_address}
            </Typography>
            {row.hostname && <Typography variant="caption" sx={{
              display: "block"
            }}>Hostname: {row.hostname}</Typography>}
            {row.ip_address && <Typography variant="caption" sx={{
              display: "block"
            }}>IP: {row.ip_address}</Typography>}
            {(row.vendor_label || row.vendor) && (
              <Typography variant="caption" sx={{
                display: "block"
              }}>Vendor: {row.vendor_label || row.vendor}</Typography>
            )}
            <Typography variant="caption" sx={{
              display: "block"
            }}>OS: {familyLabel}</Typography>
            {row.last_seen && (
              <Typography variant="caption" sx={{
                display: "block"
              }}>Last seen: {row.last_seen.slice(0, 10)}</Typography>
            )}
          </Box>
        );
        return (
          <Box
            sx={{
              display: "flex",
              alignItems: "center",
              gap: 0.5
            }}>
            <Tooltip title={previewContent} arrow enterDelay={500} placement="right">
              <span className={MONO_CLASS}>{params.value as string}</span>
            </Tooltip>
            {onNavigate && params.value && (
              <Tooltip title="View this MAC's DHCP lease">
                <IconButton
                  size="small"
                  color="info"
                  aria-label="View DHCP lease"
                  onClick={(e) => {
                    e.stopPropagation();
                    onNavigate('dhcp', { mac: params.value as string });
                  }}
                >
                  <DhcpIcon fontSize="small" />
                </IconButton>
              </Tooltip>
            )}
          </Box>
        );
      },
    },
    {
      field: 'ip_address',
      headerName: 'IP Address',
      width: 140,
      filterable: true,
      renderCell: (params) => (
        <TruncatedCell value={params.value as string} mono />
      ),
    },
    {
      field: 'vendor_label',
      headerName: 'Vendor / OS',
      width: 220,
      filterable: true,
      sortable: true,
      // Q3: concatenate every visible token so the toolbar quick-filter hits
      // "Windows" / "macOS" / "Linux" / "Android" etc even though those labels
      // come from the chip, not the raw field value.
      valueGetter: (_value: unknown, row: Device) => {
        const v = row.vendor_label || row.vendor || 'Unknown';
        const familyKey = (row.os_family || 'unknown').toLowerCase();
        const familyLabel = OS_FAMILY_LABEL[familyKey]?.label || 'Unknown';
        const osLabel = row.os_label || '';
        return `${v} ${familyLabel} ${osLabel}`.trim();
      },
      renderCell: (params) => {
        const vendorLabel: string | null | undefined = params.row.vendor_label || params.row.vendor;
        const osLabel: string | null | undefined = params.row.os_label;
        const osFamily: string | null | undefined = params.row.os_family;
        const displayVendor = vendorLabel || 'Unknown';
        const displayOs = osLabel || null;
        const familyKey = (osFamily || 'unknown').toLowerCase();
        const familyInfo = OS_FAMILY_LABEL[familyKey] || OS_FAMILY_LABEL.unknown;
        const fullText = [displayVendor, familyInfo.label, displayOs].filter(Boolean).join(' | ');
        // Two fixed lines (vendor, then OS chip + OS label), each cut with an
        // ellipsis, so the cell always fits the grid's default row height.
        // A wrapping layout grew to three lines and overlapped the next row.
        return (
          <Tooltip title={fullText} placement="top" enterDelay={400} disableInteractive>
            <Box
              sx={{
                display: "flex",
                flexDirection: "column",
                justifyContent: "center",
                height: "100%",
                width: "100%",
                minWidth: 0,
                lineHeight: 1.25
              }}>
              <Box sx={{ display: "flex", alignItems: "center", minWidth: 0 }}>
                {osFamilyIcon(osFamily)}
                <Typography variant="body2" component="span" noWrap sx={{ minWidth: 0 }}>
                  {displayVendor}
                </Typography>
              </Box>
              <Box sx={{ display: "flex", alignItems: "center", gap: 0.75, minWidth: 0 }}>
                <Chip
                  size="small"
                  label={familyInfo.label}
                  color={familyInfo.color}
                  variant={familyKey === 'unknown' ? 'outlined' : 'filled'}
                  sx={{ height: 18, fontSize: '0.65rem', flexShrink: 0 }}
                />
                {displayOs && (
                  <Typography variant="caption" component="span" noWrap sx={{
                    color: "text.secondary",
                    minWidth: 0
                  }}>
                    {displayOs}
                  </Typography>
                )}
              </Box>
            </Box>
          </Tooltip>
        );
      },
    },
    {
      field: 'hostname',
      headerName: 'Hostname',
      width: 180,
      filterable: true,
      renderCell: (params) =>
        params.value ? (
          <TruncatedCell value={params.value as string} />
        ) : (
          <Typography color="textSecondary">-</Typography>
        ),
    },
    {
      // Passive only: the LLDP-MED software revision the device advertised
      // to its switch. Hidden by default (see DEVICE_HIDDEN_COLUMNS).
      field: 'os_version',
      headerName: 'OS Version',
      width: 150,
      filterable: true,
      renderCell: (params) =>
        params.value ? (
          <TruncatedCell value={params.value as string} />
        ) : (
          <Typography color="textSecondary">-</Typography>
        ),
    },
    {
      field: 'port',
      headerName: 'Port',
      width: 120,
      filterable: true,
      cellClassName: MONO_CLASS,
    },
    {
      field: 'vlan',
      headerName: 'VLAN',
      width: 90,
      filterable: true,
    },
    {
      field: 'last_seen',
      headerName: 'Last Seen',
      width: 180,
      renderCell: (params) => {
        try {
          return formatDistanceToNow(new Date(params.value as string), { addSuffix: true });
        } catch {
          return params.value as string;
        }
      },
    },
    {
      field: 'first_seen',
      headerName: 'First Seen',
      width: 180,
      renderCell: (params) => {
        try {
          return formatDistanceToNow(new Date(params.value as string), { addSuffix: true });
        } catch {
          return params.value as string;
        }
      },
    },
    {
      field: 'history',
      headerName: 'History',
      width: 80,
      sortable: false,
      filterable: false,
      renderCell: (params) => (
        <Tooltip title="View change history">
          <IconButton
            color="primary"
            size="small"
            onClick={() => onViewHistory(params.row)}
            aria-label={`View history for device ${params.row.mac_address}`}
          >
            <HistoryIcon />
          </IconButton>
        </Tooltip>
      ),
    },
    {
      field: 'actions',
      headerName: 'Actions',
      width: 100,
      sortable: false,
      filterable: false,
      renderCell: (params) => (
        <Tooltip title="Delete device">
          <IconButton
            color="error"
            size="small"
            onClick={() => onDelete(params.row.id)}
            aria-label={`Delete device ${params.row.mac_address}`}
          >
            <DeleteIcon />
          </IconButton>
        </Tooltip>
      ),
    },
    // Tags column. The tag map comes from a server preference.
    {
      field: 'tags',
      headerName: 'Tags',
      width: 220,
      sortable: false,
      filterable: false,
      valueGetter: (_value: unknown, row: Device) => (tagMap[String(row.id)] ?? []).join(', '),
      renderCell: (params) => (
        <DeviceTagsChip deviceId={params.row.id} maxVisible={3} compact />
      ),
    },
    // device_kind column.
    {
      field: 'device_kind',
      headerName: 'Kind',
      width: 140,
      sortable: true,
      filterable: true,
      valueGetter: (_value: unknown, row: Device) => row.device_kind ?? '',
      renderCell: (params) => (
        <DeviceKindChip
          kind={params.row.device_kind}
          size="small"
          onClick={
            canWrite
              ? (e) => {
                  e.stopPropagation();
                  onKindMenuOpen(e.currentTarget as HTMLElement, params.row);
                }
              : undefined
          }
        />
      ),
    },
  ];
}
