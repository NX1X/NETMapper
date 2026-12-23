// SshHostKeyStatusChip - small chip for a switch whose SSH host key needs an
// admin (status changed or unknown). Renders nothing for other statuses.
// A click opens the switch detail page, where the key panel is.

import React from 'react';
import { Chip, Tooltip } from '@mui/material';
import { GppMaybe as KeyWarningIcon } from '@mui/icons-material';
import type { SshHostKeyStatus } from '../types';

interface SshHostKeyStatusChipProps {
  status: SshHostKeyStatus | null | undefined;
  onOpen?: () => void;
}

export const SshHostKeyStatusChip: React.FC<SshHostKeyStatusChipProps> = ({ status, onOpen }) => {
  if (status !== 'changed' && status !== 'unknown') return null;
  const changed = status === 'changed';
  const tooltip = changed
    ? 'The SSH host key changed. Scans are refused until an admin checks and trusts the key. Click to review.'
    : 'No SSH host key is trusted yet (policy strict). Scans are refused until an admin trusts a key. Click to review.';
  return (
    <Tooltip title={tooltip}>
      <Chip
        size="small"
        icon={<KeyWarningIcon />}
        label={changed ? 'Key changed' : 'Key untrusted'}
        color={changed ? 'error' : 'warning'}
        data-testid="ssh-host-key-chip"
        aria-label={changed ? 'SSH host key changed, review' : 'SSH host key not trusted, review'}
        onClick={
          onOpen
            ? (e: React.MouseEvent) => {
                // The row click also opens the detail; do it once.
                e.stopPropagation();
                onOpen();
              }
            : undefined
        }
      />
    </Tooltip>
  );
};

export default SshHostKeyStatusChip;
