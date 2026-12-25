// SshHostKeyStatusChip - small chip for a switch whose SSH host key needs an
// admin (status changed or unknown). Renders nothing for other statuses.
// A click opens the switch detail page, where the key panel is.

import React from 'react';
import { Chip, Tooltip } from '@mui/material';
import {
  GppBad as KeyChangedIcon,
  GppGood as KeyTrustedIcon,
  GppMaybe as KeyWarningIcon,
  HorizontalRule as KeyNoneIcon,
} from '@mui/icons-material';
import type { SshHostKeyStatus } from '../types';
import { STATUS_COLOR, STATUS_LABEL } from '../utils/sshHostKey';

const STATE_ICON: Record<SshHostKeyStatus, React.ReactElement> = {
  trusted: <KeyTrustedIcon />,
  changed: <KeyChangedIcon />,
  unknown: <KeyWarningIcon />,
  none: <KeyNoneIcon />,
  not_applicable: <KeyNoneIcon />,
};

/**
 * The host key state as a chip: the word, the status colour and a shield
 * icon whose shape differs per state, so the state never rests on colour
 * alone (trusted and changed have about the same luminance).
 */
export const SshHostKeyStateChip: React.FC<{
  status: SshHostKeyStatus;
  'data-testid'?: string;
}> = ({ status, 'data-testid': testId }) => (
  <Chip
    size="small"
    icon={STATE_ICON[status] ?? STATE_ICON.none}
    label={STATUS_LABEL[status] ?? status}
    color={STATUS_COLOR[status] ?? 'default'}
    data-testid={testId}
    data-status={status}
  />
);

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
