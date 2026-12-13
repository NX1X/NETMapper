// CredentialsRotationChip
// Displays the time since the last credential rotation for a switch.
// Renders a warning chip when the rotation is overdue (> warnAfterDays).

import React from 'react';
import { Chip, Tooltip } from '@mui/material';

interface CredentialsRotationChipProps {
  rotatedAt: string | null | undefined;
  warnAfterDays?: number;
}

function daysSince(isoString: string): number {
  const rotated = new Date(isoString);
  const now = new Date();
  const diffMs = now.getTime() - rotated.getTime();
  return Math.floor(diffMs / (1000 * 60 * 60 * 24));
}

export const CredentialsRotationChip: React.FC<CredentialsRotationChipProps> = ({
  rotatedAt,
  warnAfterDays = 90,
}) => {
  if (rotatedAt == null || rotatedAt === '') {
    return (
      <Chip
        label="Not yet rotated"
        size="small"
        variant="outlined"
        color="default"
        aria-label="credentials not yet rotated"
      />
    );
  }

  const days = daysSince(rotatedAt);
  const label = days === 0 ? 'Rotated today' : `${days} day${days !== 1 ? 's' : ''} ago`;
  const isWarning = days > warnAfterDays;

  return (
    <Tooltip
      title={`Last rotated: ${new Date(rotatedAt).toLocaleString()}`}
      arrow
    >
      <Chip
        label={label}
        size="small"
        color={isWarning ? 'warning' : 'default'}
        variant={isWarning ? 'filled' : 'outlined'}
        aria-label={`credentials rotated ${label}`}
      />
    </Tooltip>
  );
};
