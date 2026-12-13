// Displayable status chip for switches and devices.
//
// Backend derives ``online`` / ``offline`` / ``warning`` / ``unknown`` on
// SwitchResponse + DeviceResponse via a Pydantic model_validator. This
// component just renders the coloured Chip and optionally the tooltip.

import React from 'react';
import { Chip, Tooltip, type ChipProps } from '@mui/material';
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
  { label: string; color: ChipProps['color']; testid: string }
> = {
  online: { label: 'Online', color: 'success', testid: 'status-online' },
  warning: { label: 'Warning', color: 'warning', testid: 'status-warning' },
  offline: { label: 'Offline', color: 'error', testid: 'status-offline' },
  unknown: { label: 'Unknown', color: 'default', testid: 'status-unknown' },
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
      label={meta.label}
      color={meta.color}
      size={dense ? 'small' : 'medium'}
      variant="filled"
      data-testid={meta.testid}
      sx={{ fontWeight: 500 }}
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
