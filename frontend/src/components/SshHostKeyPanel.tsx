// SshHostKeyPanel - the stored SSH host key of one endpoint (a switch or an
// SSH DHCP source): status, key type, fingerprint, who trusted it and when,
// and a pending key the device presented that is not trusted yet.
//
// Users with ssh_host_keys:manage (admin by default) get three actions, each
// behind a confirmation dialog: trust the pending key, forget the stored
// record, and fetch the key now (a key exchange only, no login). After a
// trust or a forget, a caller that passes onScanNow gets a "Scan now" action
// (the switch page scans only that switch).
//
// The API checks every action itself; canManage only hides the buttons.

import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  AlertTitle,
  Box,
  Button,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  Grid,
  IconButton,
  Paper,
  Stack,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  ContentCopy as CopyIcon,
  DeleteOutlined as ForgetIcon,
  PlayArrow as ScanIcon,
  Refresh as FetchIcon,
  VerifiedUser as TrustIcon,
} from '@mui/icons-material';
import { sshHostKeyApi } from '../services/api';
import type { SshHostKey } from '../types';
import { RelativeDate } from './RelativeDate';
import { FONT } from '../theme/tokens';
import { SshHostKeyStateChip } from './SshHostKeyStatusChip';
import {
  SSH_HOST_KEY_PANEL_ID,
  TRUST_SOURCE_LABEL,
  hostKeyActionError,
  pendingFingerprintFrom,
} from '../utils/sshHostKey';

export type SshHostKeyTarget = { kind: 'switch' | 'dhcp-source'; id: number };

interface SshHostKeyPanelProps {
  target: SshHostKeyTarget;
  /** True when the user holds ssh_host_keys:manage (or is an admin). */
  canManage: boolean;
  /** Called with the new record after a trust, forget or fetch. */
  onChanged?: (key: SshHostKey) => void;
  /** Render no Paper frame (for use inside a dialog). */
  embedded?: boolean;
  /**
   * Starts a scan (the App-level useStartScan trigger, which also handles a
   * 409 when a scan runs). When set, the panel offers "Scan now" after a
   * trust and after a forget.
   */
  onScanNow?: () => Promise<void>;
  /** True while a scan runs; disables "Scan now". */
  scanning?: boolean;
}

type DialogKind = 'trust' | 'forget' | 'fetch' | null;

// Endpoints and fingerprints in the theme mono face (IBM Plex Mono).
const monoSx = {
  fontFamily: FONT.mono,
  fontVariantLigatures: 'none',
  wordBreak: 'break-all',
} as const;

const Fingerprint: React.FC<{ value: string; testId?: string }> = ({ value, testId }) => {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };
  return (
    <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
      <Typography variant="body2" sx={monoSx} data-testid={testId}>
        {value}
      </Typography>
      <Tooltip title={copied ? 'Copied' : 'Copy fingerprint'}>
        <IconButton
          size="small"
          aria-label="copy fingerprint"
          onClick={() => void copy()}
          onMouseLeave={() => setCopied(false)}
        >
          <CopyIcon fontSize="inherit" />
        </IconButton>
      </Tooltip>
    </Box>
  );
};

const Field: React.FC<{ label: string; children: React.ReactNode }> = ({ label, children }) => (
  <Box>
    <Typography variant="caption" sx={{ color: 'text.secondary' }}>
      {label}
    </Typography>
    <Box>{children}</Box>
  </Box>
);

export const SshHostKeyPanel: React.FC<SshHostKeyPanelProps> = ({
  target,
  canManage,
  onChanged,
  embedded = false,
  onScanNow,
  scanning = false,
}) => {
  const [key, setKey] = useState<SshHostKey | null>(null);
  // The action that offers "Scan now": set after a trust or a forget, until
  // the user starts a scan or closes the notice.
  const [offerScan, setOfferScan] = useState<'trust' | 'forget' | null>(null);
  const [scanStarting, setScanStarting] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [dialog, setDialog] = useState<DialogKind>(null);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const fetchKey = useCallback(
    (): Promise<SshHostKey> =>
      target.kind === 'switch'
        ? sshHostKeyApi.getForSwitch(target.id)
        : sshHostKeyApi.getForDhcpSource(target.id),
    [target.kind, target.id],
  );

  // Loads once per target. Callers give the panel a key per target, so a new
  // target mounts a fresh panel that starts in the loading state.
  useEffect(() => {
    let alive = true;
    fetchKey()
      .then((k) => {
        if (alive) setKey(k);
      })
      .catch((e: unknown) => {
        if (alive) setLoadError(hostKeyActionError(e));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [fetchKey]);

  const applyKey = (k: SshHostKey) => {
    setKey(k);
    onChanged?.(k);
  };

  const closeDialog = () => {
    if (!busy) {
      setDialog(null);
      setActionError(null);
    }
  };

  const reloadQuietly = async () => {
    try {
      applyKey(await fetchKey());
    } catch {
      // The action error above already tells the user what happened.
    }
  };

  const doTrust = async () => {
    if (!key?.id || !key.pending) return;
    setBusy(true);
    setActionError(null);
    try {
      const updated = await sshHostKeyApi.trust(key.id, key.pending.fingerprint_sha256);
      applyKey(updated);
      setDialog(null);
      setNotice('Key trusted. The next scan uses it.');
      setOfferScan(onScanNow ? 'trust' : null);
    } catch (e) {
      setActionError(hostKeyActionError(e));
      // 409: the pending key changed again. Show the new one in the panel.
      if (pendingFingerprintFrom(e)) await reloadQuietly();
    } finally {
      setBusy(false);
    }
  };

  const doForget = async () => {
    if (!key?.id) return;
    setBusy(true);
    setActionError(null);
    try {
      await sshHostKeyApi.forget(key.id);
      setDialog(null);
      // The next connection trusts the presented key (accept-new) or is
      // refused and stores it as pending (strict). "Scan now" re-pins it.
      setNotice(
        onScanNow
          ? 'Key forgotten. The next scan trusts the presented key or refuses it, as the SSH host key policy says.'
          : 'Key forgotten.',
      );
      setOfferScan(onScanNow ? 'forget' : null);
      await reloadQuietly();
    } catch (e) {
      setActionError(hostKeyActionError(e));
    } finally {
      setBusy(false);
    }
  };

  const doFetch = async () => {
    setBusy(true);
    setActionError(null);
    try {
      const res =
        target.kind === 'switch'
          ? await sshHostKeyApi.probeSwitch(target.id)
          : await sshHostKeyApi.probeDhcpSource(target.id);
      applyKey(res.host_key);
      setDialog(null);
      setNotice(
        res.result === 'matched'
          ? `The device presented the trusted key (${res.fingerprint_sha256}).`
          : `The device presented a key that is not trusted: ${res.fingerprint_sha256}. Review it below.`,
      );
    } catch (e) {
      setActionError(hostKeyActionError(e));
    } finally {
      setBusy(false);
    }
  };

  const doScanNow = async () => {
    if (!onScanNow) return;
    setScanStarting(true);
    try {
      await onScanNow();
      setNotice(
        `${offerScan === 'forget' ? 'Key forgotten' : 'Key trusted'}. A scan started; its progress shows in the top bar.`,
      );
      setOfferScan(null);
    } finally {
      setScanStarting(false);
    }
  };

  const closeNotice = () => {
    setNotice(null);
    setOfferScan(null);
  };

  if (loading && !key) {
    return (
      <Box sx={{ py: 2, display: 'flex', justifyContent: 'center' }}>
        <CircularProgress size={24} aria-label="loading ssh host key" />
      </Box>
    );
  }

  if (loadError && !key) {
    return (
      <Alert severity="error" sx={{ mb: 2 }} data-testid="ssh-host-key-load-error">
        {loadError}
      </Alert>
    );
  }

  if (!key || key.status === 'not_applicable') return null;

  const endpoint = `${key.host}:${key.port}`;
  const pending = key.pending;

  const body = (
    <>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1.5, flexWrap: 'wrap' }}>
        <Typography variant="h6" component="h2" sx={{ flexGrow: 1 }}>
          SSH host key
        </Typography>
        <SshHostKeyStateChip status={key.status} data-testid="ssh-host-key-status" />
      </Box>

      {notice && (
        <Alert
          severity="info"
          sx={{ mb: 2 }}
          onClose={closeNotice}
          data-testid="ssh-host-key-notice"
          action={
            offerScan && onScanNow ? (
              <Button
                color="inherit"
                size="small"
                startIcon={
                  scanStarting || scanning ? (
                    <CircularProgress size={14} color="inherit" />
                  ) : (
                    <ScanIcon />
                  )
                }
                onClick={() => void doScanNow()}
                disabled={scanStarting || scanning}
              >
                Scan now
              </Button>
            ) : undefined
          }
        >
          {notice}
        </Alert>
      )}

      <Grid container spacing={2}>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <Field label="Endpoint">
            <Typography variant="body2" sx={monoSx}>
              {endpoint}
            </Typography>
          </Field>
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <Field label="Key type">
            <Typography variant="body2">{key.key_type ?? '-'}</Typography>
          </Field>
        </Grid>
        <Grid size={{ xs: 12, md: 6 }}>
          <Field label="Trusted fingerprint (SHA256)">
            {key.fingerprint_sha256 ? (
              <Fingerprint value={key.fingerprint_sha256} testId="ssh-host-key-fingerprint" />
            ) : (
              <Typography variant="body2" color="text.secondary">
                None
              </Typography>
            )}
          </Field>
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <Field label="Trust">
            <Typography variant="body2">
              {key.trust_source ? (TRUST_SOURCE_LABEL[key.trust_source] ?? key.trust_source) : '-'}
              {key.trusted_by ? ` (${key.trusted_by})` : ''}
            </Typography>
            {key.trusted_at && (
              <Typography variant="caption" color="text.secondary">
                <RelativeDate value={key.trusted_at} />
              </Typography>
            )}
          </Field>
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <Field label="First seen">
            <Typography variant="body2">
              <RelativeDate value={key.first_seen_at} />
            </Typography>
          </Field>
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <Field label="Last seen">
            <Typography variant="body2">
              <RelativeDate value={key.last_seen_at} />
            </Typography>
          </Field>
        </Grid>
      </Grid>

      {key.status === 'none' && (
        <Typography variant="body2" color="text.secondary" sx={{ mt: 2 }}>
          NETMapper has not stored a key for this endpoint yet. It learns the key
          on the next connection (policy accept-new), or an admin fetches and
          trusts it (policy strict).
        </Typography>
      )}

      {pending && (
        <Alert
          severity={pending.reason === 'changed' ? 'error' : 'warning'}
          sx={{ mt: 2 }}
          data-testid="ssh-host-key-pending"
        >
          <AlertTitle>
            {pending.reason === 'changed'
              ? 'The device presented a different key'
              : 'The device presented a key that is not trusted yet'}
          </AlertTitle>
          <Typography variant="body2" sx={{ mb: 1 }}>
            NETMapper refuses to connect until an admin trusts a key. Seen{' '}
            {pending.seen_count} time{pending.seen_count === 1 ? '' : 's'}, last{' '}
            <RelativeDate value={pending.last_seen_at} />.
          </Typography>
          <Grid container spacing={2}>
            <Grid size={{ xs: 12, md: 6 }}>
              <Field label={`Stored (trusted)${key.key_type ? `, ${key.key_type}` : ''}`}>
                {key.fingerprint_sha256 ? (
                  <Typography variant="body2" sx={monoSx} data-testid="ssh-host-key-stored-fp">
                    {key.fingerprint_sha256}
                  </Typography>
                ) : (
                  <Typography variant="body2" data-testid="ssh-host-key-stored-fp">
                    None
                  </Typography>
                )}
              </Field>
            </Grid>
            <Grid size={{ xs: 12, md: 6 }}>
              <Field label={`Presented now, ${pending.key_type}`}>
                <Fingerprint
                  value={pending.fingerprint_sha256}
                  testId="ssh-host-key-presented-fp"
                />
              </Field>
            </Grid>
          </Grid>
          {!canManage && (
            <Typography variant="body2" sx={{ mt: 1 }}>
              Ask an admin to check and trust the key.
            </Typography>
          )}
        </Alert>
      )}

      {canManage && (
        <Stack direction="row" spacing={1} sx={{ mt: 2, flexWrap: 'wrap', rowGap: 1 }}>
          {pending && key.id != null && (
            <Button
              variant="contained"
              color="warning"
              startIcon={<TrustIcon />}
              onClick={() => setDialog('trust')}
            >
              Trust this key
            </Button>
          )}
          {key.id != null && (
            <Button
              variant="outlined"
              color="error"
              startIcon={<ForgetIcon />}
              onClick={() => setDialog('forget')}
            >
              Forget key
            </Button>
          )}
          <Button variant="outlined" startIcon={<FetchIcon />} onClick={() => setDialog('fetch')}>
            Fetch key now
          </Button>
        </Stack>
      )}

      {/* Trust: repeats the fingerprint and asks for a check on the device. */}
      <Dialog open={dialog === 'trust'} onClose={closeDialog} maxWidth="sm" fullWidth>
        <DialogTitle>Trust this SSH host key?</DialogTitle>
        <DialogContent>
          <DialogContentText component="div">
            <Typography variant="body2" sx={{ mb: 1 }}>
              Endpoint <Box component="span" sx={monoSx}>{endpoint}</Box>, key type{' '}
              {pending?.key_type}:
            </Typography>
            <Typography
              variant="body1"
              sx={{ ...monoSx, fontWeight: 600, mb: 2 }}
              data-testid="trust-dialog-fingerprint"
            >
              {pending?.fingerprint_sha256}
            </Typography>
            <Typography variant="body2" sx={{ mb: 1 }}>
              Compare this fingerprint with the one the device shows on its own
              console: use the vendor's command that shows the SSH host key
              fingerprint, or <code>ssh-keygen -lf</code> with the public host key
              file on a Linux host.
            </Typography>
            <Typography variant="body2">
              Trust the key only if the two match. NETMapper then connects with it
              and refuses any other key.
            </Typography>
          </DialogContentText>
          {actionError && (
            <Alert severity="error" sx={{ mt: 2 }}>
              {actionError}
            </Alert>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={closeDialog} disabled={busy}>
            Cancel
          </Button>
          <Button
            variant="contained"
            color="warning"
            onClick={() => void doTrust()}
            disabled={busy || !pending}
          >
            {busy ? 'Trusting...' : 'Trust this key'}
          </Button>
        </DialogActions>
      </Dialog>

      <Dialog open={dialog === 'forget'} onClose={closeDialog} maxWidth="sm" fullWidth>
        <DialogTitle>Forget the stored key?</DialogTitle>
        <DialogContent>
          <DialogContentText component="div">
            <Typography variant="body2" sx={{ mb: 1 }}>
              This deletes the trusted and the pending key of{' '}
              <Box component="span" sx={monoSx}>{endpoint}</Box>.
            </Typography>
            <Typography variant="body2">
              With the policy accept-new, the next connection trusts whatever key
              the device presents then. With the policy strict, connections stay
              refused until an admin trusts a key.
            </Typography>
          </DialogContentText>
          {actionError && (
            <Alert severity="error" sx={{ mt: 2 }}>
              {actionError}
            </Alert>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={closeDialog} disabled={busy}>
            Cancel
          </Button>
          <Button variant="contained" color="error" onClick={() => void doForget()} disabled={busy}>
            {busy ? 'Forgetting...' : 'Forget key'}
          </Button>
        </DialogActions>
      </Dialog>

      <Dialog open={dialog === 'fetch'} onClose={closeDialog} maxWidth="sm" fullWidth>
        <DialogTitle>Fetch the key now?</DialogTitle>
        <DialogContent>
          <DialogContentText component="div">
            <Typography variant="body2">
              NETMapper connects to{' '}
              <Box component="span" sx={monoSx}>{endpoint}</Box> and reads its SSH host
              key. It does not log in and sends no credentials. If the key is not
              the trusted key, NETMapper stores it as pending for you to review. It
              does not trust it.
            </Typography>
          </DialogContentText>
          {actionError && (
            <Alert severity="error" sx={{ mt: 2 }}>
              {actionError}
            </Alert>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={closeDialog} disabled={busy}>
            Cancel
          </Button>
          <Button variant="contained" onClick={() => void doFetch()} disabled={busy}>
            {busy ? 'Fetching...' : 'Fetch key now'}
          </Button>
        </DialogActions>
      </Dialog>
    </>
  );

  if (embedded) {
    return (
      <Box id={SSH_HOST_KEY_PANEL_ID} data-testid="ssh-host-key-panel">
        {body}
      </Box>
    );
  }
  return (
    <Paper
      variant="outlined"
      sx={{ p: 2, mb: 3, scrollMarginTop: 80 }}
      id={SSH_HOST_KEY_PANEL_ID}
      data-testid="ssh-host-key-panel"
    >
      {body}
    </Paper>
  );
};

export default SshHostKeyPanel;
