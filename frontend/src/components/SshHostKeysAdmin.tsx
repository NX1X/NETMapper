// SshHostKeysAdmin - Admin > SSH host keys: every stored endpoint record
// (GET /ssh-host-keys) with status and host filters, and Forget.
// Trusting a pending key happens on the switch page or the DHCP source,
// where the admin sees the device the key belongs to.

import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  IconButton,
  MenuItem,
  Paper,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import { DeleteOutlined as ForgetIcon, Refresh as RefreshIcon } from '@mui/icons-material';
import { sshHostKeyApi } from '../services/api';
import type { SshHostKey } from '../types';
import { RelativeDate } from './RelativeDate';
import { hostKeyActionError } from '../utils/sshHostKey';
import { FONT } from '../theme/tokens';
import { SshHostKeyStateChip } from './SshHostKeyStatusChip';
import { FeatureHint } from './FeatureHint';

type StatusFilter = '' | 'trusted' | 'changed' | 'unknown';

// Endpoints and fingerprints in the theme mono face (IBM Plex Mono).
const monoSx = {
  fontFamily: FONT.mono,
  fontSize: '0.8125rem',
  fontVariantLigatures: 'none',
  wordBreak: 'break-all',
} as const;

export const SshHostKeysAdmin: React.FC = () => {
  const [rows, setRows] = useState<SshHostKey[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<StatusFilter>('');
  const [host, setHost] = useState('');
  const [appliedHost, setAppliedHost] = useState('');
  const [forgetTarget, setForgetTarget] = useState<SshHostKey | null>(null);
  const [forgetBusy, setForgetBusy] = useState(false);
  const [forgetError, setForgetError] = useState<string | null>(null);

  // Bumped to load again with the same filters (Reload, after Forget).
  const [reloadTick, setReloadTick] = useState(0);

  useEffect(() => {
    let alive = true;
    sshHostKeyApi
      .list({ status: status || undefined, host: appliedHost.trim() || undefined })
      .then((list) => {
        if (!alive) return;
        setRows(list);
        setError(null);
      })
      .catch((e: unknown) => {
        if (alive) setError(hostKeyActionError(e));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [status, appliedHost, reloadTick]);

  const load = useCallback(() => {
    setLoading(true);
    setReloadTick((t) => t + 1);
  }, []);

  const doForget = async () => {
    if (!forgetTarget?.id) return;
    setForgetBusy(true);
    setForgetError(null);
    try {
      await sshHostKeyApi.forget(forgetTarget.id);
      setForgetTarget(null);
      load();
    } catch (e) {
      setForgetError(hostKeyActionError(e));
    } finally {
      setForgetBusy(false);
    }
  };

  return (
    <Box data-testid="ssh-host-keys-admin">
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, mb: 1 }}>
        <Typography variant="h6">SSH host keys</Typography>
        <FeatureHint hint="ssh-host-keys" label="About SSH host keys" />
      </Box>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        One record per SSH endpoint (host and port) that switch scans and SSH DHCP
        sources connect to. To trust a pending key, open the switch or the DHCP
        source it belongs to.
      </Typography>
      <Box sx={{ display: 'flex', gap: 2, mb: 2, flexWrap: 'wrap', alignItems: 'center' }}>
        <TextField
          select
          size="small"
          label="Status"
          value={status}
          onChange={(e) => setStatus(e.target.value as StatusFilter)}
          sx={{ minWidth: 180 }}
        >
          <MenuItem value="">All</MenuItem>
          <MenuItem value="trusted">Trusted</MenuItem>
          <MenuItem value="changed">Key changed</MenuItem>
          <MenuItem value="unknown">Not trusted yet</MenuItem>
        </TextField>
        <TextField
          size="small"
          label="Host"
          value={host}
          onChange={(e) => setHost(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') setAppliedHost(host);
          }}
          onBlur={() => setAppliedHost(host)}
          helperText="Exact host or IP address"
        />
        <Tooltip title="Reload">
          <span>
            <IconButton onClick={load} disabled={loading} aria-label="reload ssh host keys">
              <RefreshIcon />
            </IconButton>
          </span>
        </Tooltip>
      </Box>
      {error && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {error}
        </Alert>
      )}
      <Paper variant="outlined">
        <Table size="small" aria-label="ssh host keys">
          <TableHead>
            <TableRow>
              <TableCell sx={{ fontWeight: 600 }}>Endpoint</TableCell>
              <TableCell sx={{ fontWeight: 600 }}>Status</TableCell>
              <TableCell sx={{ fontWeight: 600 }}>Trusted key</TableCell>
              <TableCell sx={{ fontWeight: 600 }}>Pending key</TableCell>
              <TableCell sx={{ fontWeight: 600 }}>Last seen</TableCell>
              <TableCell sx={{ fontWeight: 600 }}>Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {loading && !rows && (
              <TableRow>
                <TableCell colSpan={6} align="center">
                  <CircularProgress size={20} />
                </TableCell>
              </TableRow>
            )}
            {rows && rows.length === 0 && (
              <TableRow>
                <TableCell colSpan={6}>
                  <Typography variant="body2" color="text.secondary">
                    No stored SSH host keys match.
                  </Typography>
                </TableCell>
              </TableRow>
            )}
            {rows?.map((k) => (
              <TableRow key={k.id ?? `${k.host}:${k.port}`} hover>
                <TableCell sx={monoSx}>
                  {k.host}:{k.port}
                </TableCell>
                <TableCell>
                  <SshHostKeyStateChip status={k.status} />
                </TableCell>
                <TableCell>
                  {k.fingerprint_sha256 ? (
                    <>
                      <Typography variant="caption" color="text.secondary">
                        {k.key_type}
                      </Typography>
                      <Box sx={monoSx}>{k.fingerprint_sha256}</Box>
                    </>
                  ) : (
                    '-'
                  )}
                </TableCell>
                <TableCell>
                  {k.pending ? (
                    <>
                      <Typography variant="caption" color="text.secondary">
                        {k.pending.key_type}, seen {k.pending.seen_count}x
                      </Typography>
                      <Box sx={monoSx}>{k.pending.fingerprint_sha256}</Box>
                    </>
                  ) : (
                    '-'
                  )}
                </TableCell>
                <TableCell>
                  <RelativeDate value={k.pending?.last_seen_at ?? k.last_seen_at} />
                </TableCell>
                <TableCell>
                  {k.id != null && (
                    <Tooltip title="Forget key">
                      <IconButton
                        size="small"
                        color="error"
                        onClick={() => {
                          setForgetError(null);
                          setForgetTarget(k);
                        }}
                        aria-label={`Forget key of ${k.host}:${k.port}`}
                      >
                        <ForgetIcon fontSize="small" />
                      </IconButton>
                    </Tooltip>
                  )}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Paper>

      <Dialog
        open={forgetTarget !== null}
        onClose={() => !forgetBusy && setForgetTarget(null)}
        maxWidth="sm"
        fullWidth
      >
        <DialogTitle>Forget the stored key?</DialogTitle>
        <DialogContent>
          <DialogContentText>
            This deletes the trusted and the pending key of {forgetTarget?.host}:
            {forgetTarget?.port}. With the policy accept-new, the next connection
            trusts whatever key the device presents then. With the policy strict,
            connections stay refused until an admin trusts a key.
          </DialogContentText>
          {forgetError && (
            <Alert severity="error" sx={{ mt: 2 }}>
              {forgetError}
            </Alert>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setForgetTarget(null)} disabled={forgetBusy}>
            Cancel
          </Button>
          <Button
            variant="contained"
            color="error"
            onClick={() => void doForget()}
            disabled={forgetBusy}
          >
            {forgetBusy ? 'Forgetting...' : 'Forget key'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

export default SshHostKeysAdmin;
