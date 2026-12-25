// Displayable status chip for switches and devices.
//
// Backend derives ``online`` / ``offline`` / ``warning`` / ``unknown`` on
// SwitchResponse + DeviceResponse via a Pydantic model_validator. This
// component renders the Chip and optionally the tooltip.
//
// The chip uses the theme status colours (fill + text). Online and offline
// have about the same luminance, so every state also carries a word and an
// icon with its own shape: colour is never the only cue.

import React from 'react';
import { Chip, Tooltip, type ChipProps } from '@mui/material';
import {
  Cancel as OfflineIcon,
  CheckCircle as OnlineIcon,
  HelpOutlined as UnknownIcon,
  Warning as WarningIcon,
} from '@mui/icons-material';
import type { EntityStatus } from '../types';

interface StatusChipProps {
  status?: EntityStatus | null;
  /** Optional tooltip text to explain the state (e.g. last scan error). */
  tooltip?: string | null;
  /** Compact chip inside DataGrids; defaults to false. */
  dense?: boolean;
}

const STATUS_META: Record<
  EntityStatus,
  { label: string; color: ChipProps['color']; testid: string; icon: React.ReactElement }
> = {
  online: { label: 'Online', color: 'success', testid: 'status-online', icon: <OnlineIcon /> },
  warning: { label: 'Warning', color: 'warning', testid: 'status-warning', icon: <WarningIcon /> },
  offline: { label: 'Offline', color: 'error', testid: 'status-offline', icon: <OfflineIcon /> },
  unknown: { label: 'Unknown', color: 'default', testid: 'status-unknown', icon: <UnknownIcon /> },
};

export const StatusChip: React.FC<StatusChipProps> = ({
  status,
  tooltip,
  dense = false,
}) => {
  const key: EntityStatus = status ?? 'unknown';
  const meta = STATUS_META[key] ?? STATUS_META.unknown;
  const chip = (
    <Chip
      icon={meta.icon}
      label={meta.label}
      color={meta.color}
      size={dense ? 'small' : 'medium'}
      variant="filled"
      data-testid={meta.testid}
    />
  );
  if (tooltip) {
    return (
      <Tooltip title={tooltip} arrow>
        <span>{chip}</span>
      </Tooltip>
    );
  }
  return chip;
};
