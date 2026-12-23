// HostKeyErrorAlert - explains a refused SSH host key (scan, DHCP source,
// import) and links to the place where an admin can review the key.
// Renders nothing unless the error code is an ssh_host_key_* code.

import React from 'react';
import { Alert, AlertTitle, Button } from '@mui/material';
import { isSshHostKeyErrorCode } from '../types';
import { hostKeyErrorText } from '../utils/sshHostKey';

interface HostKeyErrorAlertProps {
  /** Machine-readable error code, e.g. last_scan_error_code. */
  code: string | null | undefined;
  /** Free-text error of the backend, shown for codes this UI does not know. */
  message?: string | null;
  /** Opens the host key panel. Without it, no action button is shown. */
  onReview?: () => void;
  sx?: React.ComponentProps<typeof Alert>['sx'];
}

export const HostKeyErrorAlert: React.FC<HostKeyErrorAlertProps> = ({
  code,
  message,
  onReview,
  sx,
}) => {
  if (!isSshHostKeyErrorCode(code)) return null;
  const errorCode = code as string;
  const severity = errorCode === 'ssh_host_key_store_unavailable' ? 'warning' : 'error';
  return (
    <Alert
      severity={severity}
      sx={sx}
      data-testid="host-key-error-alert"
      action={
        onReview ? (
          <Button color="inherit" size="small" onClick={onReview}>
            Review SSH host key
          </Button>
        ) : undefined
      }
    >
      <AlertTitle>SSH host key check refused the connection</AlertTitle>
      {hostKeyErrorText(errorCode, message)}
    </Alert>
  );
};

export default HostKeyErrorAlert;
