// SendDiagnosticsDialog - in-app diagnostics report composer.
//
// Lets the user see a prefilled diagnostic summary (version, UA, URL,
// recent errors, role) and a free-text description, then copy everything
// to clipboard or send it on. When the operator has configured a support
// email, the send button opens a prefilled email to it; otherwise it opens
// the public GitHub issue tracker. The summary is generated locally and is
// sanitized - it never contains passwords, tokens, keys or the license JWT.
// Nothing is uploaded automatically; the user reviews and sends the report
// themselves.

import React, { useCallback, useEffect, useReducer } from 'react';
import {
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Stack,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  BugReport as BugReportIcon,
  ContentCopy as CopyIcon,
  Email as EmailIcon,
} from '@mui/icons-material';
import { authApi, adminApi } from '../services/api';
import { useOrganization } from '../hooks/useOrganization';
import { ISSUES_URL, supportHref } from '../branding';
import { APP_VERSION } from '../appVersion';

interface SendDiagnosticsDialogProps {
  open: boolean;
  onClose: () => void;
  /** Recent console errors from the ring buffer (passed in at open time). */
  recentErrors: string[];
}

interface DiagInfo {
  version: string;
  userAgent: string;
  currentUrl: string;
  userRole: string;
}

interface DialogState {
  diagInfo: DiagInfo | null;
  description: string;
  copyDone: boolean;
}

type DialogAction =
  | { type: 'reset' }
  | { type: 'loaded'; payload: DiagInfo }
  | { type: 'setDescription'; payload: string }
  | { type: 'copied' }
  | { type: 'copyReset' };

function dialogReducer(state: DialogState, action: DialogAction): DialogState {
  switch (action.type) {
    case 'reset':
      return { diagInfo: null, description: '', copyDone: false };
    case 'loaded':
      return { ...state, diagInfo: action.payload };
    case 'setDescription':
      return { ...state, description: action.payload };
    case 'copied':
      return { ...state, copyDone: true };
    case 'copyReset':
      return { ...state, copyDone: false };
  }
}

async function fetchDiagInfo(): Promise<DiagInfo> {
  let version = APP_VERSION;
  let userRole = 'unknown';

  try {
    const sys = await adminApi.getSystem();
    version = sys.version;
  } catch {
    // Non-admin or backend unavailable - use the version of this UI build.
  }

  try {
    const me = await authApi.me();
    userRole = me.role;
  } catch {
    // Session expired or network error.
  }

  return {
    version,
    userAgent: navigator.userAgent,
    currentUrl: window.location.href,
    userRole,
  };
}

function buildSummary(
  info: DiagInfo,
  recentErrors: string[],
  description: string
): string {
  const errorSection =
    recentErrors.length > 0
      ? recentErrors.map((e) => `  - ${e}`).join('\n')
      : '  (none recorded)';

  return [
    '## Diagnostic report',
    '',
    `**NETMapper version:** ${info.version}`,
    `**Browser:** ${info.userAgent}`,
    `**Page URL:** ${info.currentUrl}`,
    `**User role:** ${info.userRole}`,
    '',
    '**Recent console errors (last 5):**',
    errorSection,
    '',
    '## Description',
    '',
    description || '(no description provided)',
  ].join('\n');
}

export const SendDiagnosticsDialog: React.FC<SendDiagnosticsDialogProps> = ({
  open,
  onClose,
  recentErrors,
}) => {
  const [state, dispatch] = useReducer(dialogReducer, {
    diagInfo: null,
    description: '',
    copyDone: false,
  });

  const loadDiagInfo = useCallback(() => {
    dispatch({ type: 'reset' });
    fetchDiagInfo()
      .then((info) => dispatch({ type: 'loaded', payload: info }))
      .catch(() =>
        dispatch({
          type: 'loaded',
          payload: {
            version: APP_VERSION,
            userAgent: navigator.userAgent,
            currentUrl: window.location.href,
            userRole: 'unknown',
          },
        })
      );
  }, []);

  useEffect(() => {
    if (open) {
      loadDiagInfo();
    }
  }, [open, loadDiagInfo]);

  const { diagInfo, description, copyDone } = state;
  const { profile: orgProfile } = useOrganization();
  const supportEmail = orgProfile?.support_email;

  const summary = diagInfo
    ? buildSummary(diagInfo, recentErrors, description)
    : 'Loading diagnostic info...';

  const handleCopy = () => {
    navigator.clipboard.writeText(summary).then(() => {
      dispatch({ type: 'copied' });
      setTimeout(() => dispatch({ type: 'copyReset' }), 2000);
    });
  };

  const handleEmail = () => {
    window.location.href = supportHref(supportEmail, 'NETMapper problem report', summary);
  };

  const handleOpenIssue = () => {
    window.open(ISSUES_URL, '_blank', 'noopener,noreferrer');
  };

  const sendHint = supportEmail
    ? `"Email support" to open your email client with this report addressed to ${supportEmail}.`
    : '"Open a GitHub issue" to report it on the public issue tracker (paste the copied report there).';

  return (
    <Dialog open={open} onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle>Send diagnostics</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <Typography variant="body2" sx={{
            color: "text.secondary"
          }}>
            The report below is generated locally - nothing is uploaded
            automatically. Use "Copy to clipboard" to paste it anywhere, or{' '}
            {sendHint}
          </Typography>

          <TextField
            label="Diagnostic summary"
            multiline
            minRows={8}
            maxRows={14}
            value={summary}
            fullWidth
            slotProps={{
              input: { readOnly: true },
              htmlInput: { 'aria-label': 'diagnostic summary' }
            }} />

          <TextField
            label="Describe your issue"
            multiline
            minRows={3}
            maxRows={8}
            value={description}
            onChange={(e) => dispatch({ type: 'setDescription', payload: e.target.value })}
            placeholder="Describe what you were doing and what went wrong..."
            fullWidth
            slotProps={{
              htmlInput: { 'aria-label': 'issue description' }
            }}
          />
        </Stack>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2, gap: 1 }}>
        <Button onClick={onClose} color="inherit">
          Close
        </Button>
        <Tooltip title="Copy the full report to clipboard">
          <Button
            variant="outlined"
            startIcon={<CopyIcon />}
            onClick={handleCopy}
            aria-label="copy diagnostics to clipboard"
          >
            {copyDone ? 'Copied!' : 'Copy to clipboard'}
          </Button>
        </Tooltip>
        {supportEmail ? (
          <Tooltip title={`Open your email client with this report addressed to ${supportEmail}`}>
            <Button
              variant="contained"
              startIcon={<EmailIcon />}
              onClick={handleEmail}
              aria-label="email diagnostics to support"
            >
              Email support
            </Button>
          </Tooltip>
        ) : (
          <Tooltip title="Open the NETMapper issue tracker on GitHub in a new tab">
            <Button
              variant="contained"
              startIcon={<BugReportIcon />}
              onClick={handleOpenIssue}
              aria-label="open a GitHub issue"
            >
              Open a GitHub issue
            </Button>
          </Tooltip>
        )}
      </DialogActions>
    </Dialog>
  );
};
