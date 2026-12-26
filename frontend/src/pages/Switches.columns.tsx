// Column definitions for the Switches DataGrid.
// Extracted from Switches.tsx to reduce re-render surface.
//
// makeSwitchColumns() returns a GridColDef<Switch>[] array.
// Callbacks that originate in page state are passed in as arguments so the
// factory is pure and the page can memoize the result with useMemo.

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
  Edit as EditIcon,
  Delete as DeleteIcon,
  Key as KeyIcon,
} from '@mui/icons-material';
import type { ReactNode } from 'react';
import type { GridColDef } from '@mui/x-data-grid';
import { formatDistanceToNow } from 'date-fns';
import { TruncatedCell } from '../components/TruncatedCell';
import { CredentialsRotationChip } from '../components/CredentialsRotationChip';
import type { Switch } from '../types';
import { DEVICE_TYPES } from '../types';
import { StatusChip } from '../components/StatusChip';
import { SshHostKeyStatusChip } from '../components/SshHostKeyStatusChip';
import { SshProfileChip } from '../components/SshProfileField';

// ---------------------------------------------------------------------------
// Column factory
// ---------------------------------------------------------------------------

export interface SwitchColumnCallbacks {
  onEdit: (sw: Switch) => void;
  onDelete: (id: number) => void;
  /** Opens the switch detail page (used by the SSH host key chip). */
  onOpenDetail?: (sw: Switch) => void;
  /** False drops the Edit / Delete column (no `switches:write`). Defaults to true. */
  canWrite?: boolean;
}

/** "model, firmware" from the last successful scan, or '' when neither is known. */
export function switchFirmwareText(row: Pick<Switch, 'model' | 'version'>): string {
  return [row.model, row.version].filter(Boolean).join(', ');
}

export function makeSwitchColumns(cb: SwitchColumnCallbacks): GridColDef<Switch>[] {
  const columns = buildSwitchColumns(cb);
  return cb.canWrite === false ? columns.filter((c) => c.field !== 'actions') : columns;
}

function buildSwitchColumns(cb: SwitchColumnCallbacks): GridColDef<Switch>[] {
  const { onEdit, onDelete, onOpenDetail } = cb;

  // Fixed widths plus the two flex columns (Name, Device Type) fit a
  // 1600 px wide window with the sidebar open, so the last column is not
  // cut off. There is no Username or Port column: GET /switches does not
  // return the login name or the SSH port (see SwitchResponse), so those
  // columns were always empty.
  return [
    {
      // Reachability-derived status chip. Distinct from
      // is_active ("enabled/disabled by the operator"): a switch can be
      // is_active=true AND status=offline if the last scan failed.
      field: 'status',
      headerName: 'Status',
      width: 110,
      renderCell: (params) => {
        const row = params.row as Switch;
        return (
          <StatusChip
            status={row.status}
            tooltip={row.last_scan_error ?? undefined}
            dense
          />
        );
      },
    },
    {
      field: 'is_active',
      headerName: 'Enabled',
      width: 95,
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
      field: 'name',
      headerName: 'Name',
      flex: 1,
      minWidth: 160,
      filterable: true,
      renderCell: (params) => <TruncatedCell value={params.value as string} />,
    },
    {
      field: 'ip_address',
      headerName: 'IP Address',
      width: 150,
      filterable: true,
      renderCell: (params) => <TruncatedCell value={params.value as string} mono />,
    },
    {
      field: 'device_type',
      headerName: 'Device Type',
      flex: 1,
      minWidth: 180,
      filterable: true,
      renderCell: (params) => {
        // Model and firmware from the last successful scan show as a second
        // line in this cell, not as an extra column, so the grid keeps its
        // width and the Actions column stays in view.
        const row = params.row as Switch;
        const deviceType = DEVICE_TYPES.find((dt) => dt.value === params.value);
        const label = deviceType?.label || (params.value as string) || '-';
        const firmware = switchFirmwareText(row);
        return (
          <Box
            sx={{
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'center',
              height: '100%',
              minWidth: 0,
              lineHeight: 1.3,
            }}
          >
            <TruncatedCell value={label} />
            <Typography
              variant="caption"
              sx={{ color: 'text.secondary' }}
              noWrap
              title={firmware || undefined}
              data-testid={`switch-firmware-${row.id}`}
            >
              {firmware || 'Model and firmware not read yet'}
            </Typography>
          </Box>
        );
      },
    },
    {
      // SSH key indicator
      field: 'has_ssh_key',
      headerName: 'Auth',
      width: 200,
      sortable: false,
      filterable: false,
      renderCell: (params) => {
        const hasSshKey: boolean = params.value === true;
        const method: string = params.row.auth_method || 'password';
        // A host key that needs an admin wins over the auth hint: scans of
        // this switch are refused until someone reviews the key.
        const keyStatus = params.row.ssh_host_key_status;
        let auth: ReactNode;
        if (keyStatus === 'changed' || keyStatus === 'unknown') {
          auth = (
            <SshHostKeyStatusChip
              status={keyStatus}
              onOpen={onOpenDetail ? () => onOpenDetail(params.row) : undefined}
            />
          );
        } else if (hasSshKey || method === 'ssh_key') {
          auth = (
            <Tooltip title="Authenticates via SSH key">
              <Chip
                icon={<KeyIcon />}
                label="SSH key"
                size="small"
                color="info"
                variant="outlined"
              />
            </Tooltip>
          );
        } else {
          auth = (
            <Typography variant="caption" sx={{ color: 'text.secondary' }}>
              Password
            </Typography>
          );
        }
        // A non-strict effective SSH profile ("default" resolved by the
        // server) shows a warning chip next to the auth hint.
        const profile =
          params.row.ssh_profile_effective ??
          (params.row.ssh_profile === 'default' ? undefined : params.row.ssh_profile);
        return (
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, height: '100%' }}>
            <SshProfileChip profile={profile} />
            {auth}
          </Box>
        );
      },
    },
    {
      field: 'last_scan',
      headerName: 'Last Scan',
      width: 150,
      renderCell: (params) => {
        if (!params.value) return <Typography color="textSecondary">Never</Typography>;
        try {
          return formatDistanceToNow(new Date(params.value as string), { addSuffix: true });
        } catch {
          return params.value as string;
        }
      },
    },
    {
      // Credential rotation status
      field: 'credentials_rotated_at',
      headerName: 'Cred. Rotation',
      width: 150,
      sortable: true,
      filterable: false,
      renderCell: (params) => (
        <CredentialsRotationChip rotatedAt={params.value as string | null | undefined} />
      ),
    },
    {
      field: 'actions',
      headerName: 'Actions',
      width: 100,
      sortable: false,
      filterable: false,
      renderCell: (params) => (
        <Box>
          <Tooltip title="Edit switch">
            <IconButton
              color="primary"
              size="small"
              onClick={() => onEdit(params.row)}
              aria-label={`Edit switch ${params.row.name}`}
            >
              <EditIcon />
            </IconButton>
          </Tooltip>
          <Tooltip title="Delete switch">
            <IconButton
              color="error"
              size="small"
              onClick={() => onDelete(params.row.id)}
              aria-label={`Delete switch ${params.row.name}`}
            >
              <DeleteIcon />
            </IconButton>
          </Tooltip>
        </Box>
      ),
    },
  ];
}
