// ExtensionsAdmin - Settings > Admin > Extensions.
//
// Lists the extensions that Core knows (GET /admin/extensions) and turns them
// on or off. The server gates every call: admin only, CSRF on the changes.

import React, { useCallback, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  Drawer,
  IconButton,
  Paper,
  Stack,
  Switch,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  Close as CloseIcon,
  InfoOutlined as DetailsIcon,
  Refresh as RefreshIcon,
} from '@mui/icons-material';
import { EmptyState } from '../components/EmptyState';
import { RelativeDate } from '../components/RelativeDate';
import { inAppDocHref } from '../data/page-help';
import { refreshExtensions } from '../extensions';
import { usePolling } from '../hooks/usePolling';
import { useToast } from '../hooks/useToast';
import { adminApi, extensionApi } from '../services/api';
import type {
  AuditLogRow,
  ExtensionInfo,
  ExtensionInfoList,
  ExtensionProvides,
} from '../types';

const DOCS_HREF = inAppDocHref({ path: 'extensions/interface.md' });

/** Rows shown in the detail drawer. */
const HISTORY_ROWS = 20;
/** The largest page GET /admin/audit-log returns. */
const AUDIT_SCAN_LIMIT = 1000;

const PROVIDES_LISTS: ReadonlyArray<[keyof ExtensionProvides, string]> = [
  ['route_prefixes', 'Routes'],
  ['channel_kinds', 'Channel kinds'],
  ['audit_formats', 'Export formats'],
  ['permissions', 'Permissions'],
  ['jobs', 'Jobs'],
  ['token_scopes', 'Token scopes'],
  ['secrets_providers', 'Secrets providers'],
];

/** "Label: a, b" lines for what an extension adds. */
function providesLines(provides: ExtensionProvides | null): string[] {
  if (!provides) return [];
  const lines = PROVIDES_LISTS.flatMap(([key, label]) => {
    const values = provides[key] as string[];
    return values.length > 0 ? [`${label}: ${values.join(', ')}`] : [];
  });
  if (provides.scheduler_coordinator) lines.push('Scheduler coordinator');
  if (provides.ui) lines.push('Pages in the web UI');
  return lines;
}

const StateChips: React.FC<{ ext: ExtensionInfo }> = ({ ext }) => (
  <Stack direction="row" spacing={0.5} useFlexGap sx={{ flexWrap: 'wrap' }}>
    {!ext.installed ? (
      <Chip size="small" variant="outlined" color="warning" label="Not installed" />
    ) : ext.loaded ? (
      <Chip size="small" variant="outlined" color="success" label="Loaded" />
    ) : (
      <Chip size="small" variant="outlined" label="Not loaded" />
    )}
    {ext.killed && (
      <Tooltip title="NETMAPPER_EXTENSIONS_DISABLED names this extension.">
        <Chip size="small" color="error" label="Killed" />
      </Tooltip>
    )}
    {ext.restart_needed && <Chip size="small" color="warning" label="Restart needed" />}
  </Stack>
);

// ============================================================
// Confirm dialog
// ============================================================

interface Change {
  ext: ExtensionInfo;
  enable: boolean;
}

const ConfirmChangeDialog: React.FC<{
  change: Change | null;
  busy: boolean;
  onConfirm: () => void;
  onClose: () => void;
}> = ({ change, busy, onConfirm, onClose }) => (
  <Dialog
    open={change !== null}
    onClose={busy ? undefined : onClose}
    maxWidth="xs"
    fullWidth
    aria-labelledby="extension-change-title"
    aria-describedby="extension-change-text"
  >
    <DialogTitle id="extension-change-title">
      {change?.enable ? 'Turn on' : 'Turn off'} {change?.ext.name}?
    </DialogTitle>
    <DialogContent>
      <DialogContentText id="extension-change-text">
        {change?.enable
          ? 'The change takes effect at the next restart of NETMapper.'
          : 'Its pages and routes stop at once. Its jobs stop. Its data stays in the database.'}
      </DialogContentText>
      {change?.enable && change.ext.loaded && (
        <DialogContentText sx={{ mt: 1 }}>
          It is still loaded, so its pages and routes can answer before the restart.
        </DialogContentText>
      )}
      {change?.enable && change.ext.killed && (
        <DialogContentText sx={{ mt: 1 }}>
          NETMAPPER_EXTENSIONS_DISABLED names it. It stays unloaded while that is so.
        </DialogContentText>
      )}
    </DialogContent>
    <DialogActions>
      <Button onClick={onClose} disabled={busy} autoFocus>
        Cancel
      </Button>
      <Button
        onClick={onConfirm}
        disabled={busy}
        variant="contained"
        color={change?.enable ? 'primary' : 'error'}
      >
        {change?.enable ? 'Turn on' : 'Turn off'}
      </Button>
    </DialogActions>
  </Dialog>
);

// ============================================================
// Detail drawer
// ============================================================

interface History {
  rows: AuditLogRow[];
  /** True when older `ext.<id>.*` rows can exist outside the searched page. */
  partial: boolean;
}

// The audit log API filters by exact action only. The `extension.*` rows have
// target_type "extension" and the id as target. The `ext.<id>.*` rows can have
// any target, so they are picked from the newest page of the whole log.
async function loadHistory(id: string): Promise<History> {
  const [state, recent] = await Promise.all([
    adminApi.getAuditLog({ target_type: 'extension', target_id: id, limit: HISTORY_ROWS }),
    adminApi.getAuditLog({ limit: AUDIT_SCAN_LIMIT }),
  ]);
  const own = recent.rows.filter((r) => r.action.startsWith(`ext.${id}.`));
  const byId = new Map([...state.rows, ...own].map((r) => [r.id, r]));
  const rows = [...byId.values()]
    .sort((a, b) => Date.parse(b.occurred_at) - Date.parse(a.occurred_at) || b.id - a.id)
    .slice(0, HISTORY_ROWS);
  return { rows, partial: recent.total > AUDIT_SCAN_LIMIT };
}

const Field: React.FC<{ label: string; children: React.ReactNode }> = ({ label, children }) => (
  <Box>
    <Typography variant="caption" component="dt" sx={{ color: 'text.secondary' }}>
      {label}
    </Typography>
    <Typography variant="body2" component="dd" sx={{ m: 0, overflowWrap: 'anywhere' }}>
      {children}
    </Typography>
  </Box>
);

const ExtensionHistory: React.FC<{ id: string }> = ({ id }) => {
  const fetchHistory = useCallback(() => loadHistory(id), [id]);
  const { data, error } = usePolling<History>(fetchHistory, { interval: 0 });

  if (error) {
    return <Alert severity="error">Failed to load the audit log: {error.message}</Alert>;
  }
  if (!data) return <CircularProgress size={24} aria-label="loading audit log" />;
  return (
    <>
      {data.rows.length === 0 ? (
        <Typography variant="body2" sx={{ color: 'text.secondary' }}>
          No audit log entries.
        </Typography>
      ) : (
        <Table size="small" aria-label="audit log of the extension">
          <TableHead>
            <TableRow>
              <TableCell>When</TableCell>
              <TableCell>Action</TableCell>
              <TableCell>By</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {data.rows.map((row) => (
              <TableRow key={row.id}>
                <TableCell>
                  <RelativeDate value={row.occurred_at} />
                </TableCell>
                <TableCell sx={{ overflowWrap: 'anywhere' }}>
                  <Typography variant="mono" component="span">
                    {row.action}
                  </Typography>
                  {typeof row.context?.reason === 'string' && (
                    <Typography variant="caption" sx={{ display: 'block' }}>
                      {row.context.reason}
                    </Typography>
                  )}
                </TableCell>
                <TableCell>{row.actor_username ?? '-'}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {data.partial && (
        <Typography variant="caption" sx={{ display: 'block', mt: 1, color: 'text.secondary' }}>
          Actions of the extension itself come from the newest {AUDIT_SCAN_LIMIT} audit log
          entries only.
        </Typography>
      )}
    </>
  );
};

const ExtensionDrawer: React.FC<{ ext: ExtensionInfo | null; onClose: () => void }> = ({
  ext,
  onClose,
}) => (
  <Drawer
    anchor="right"
    open={ext !== null}
    onClose={onClose}
    slotProps={{
      paper: {
        role: 'dialog',
        'aria-labelledby': 'extension-drawer-title',
        sx: { width: { xs: '100%', sm: 520 }, p: 2 },
      },
    }}
  >
    {ext && (
      <>
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <Typography id="extension-drawer-title" variant="h6" component="h2">
            {ext.name}
          </Typography>
          <IconButton onClick={onClose} aria-label="close details">
            <CloseIcon />
          </IconButton>
        </Box>
        <Stack component="dl" spacing={1}>
          <Field label="Id">{ext.id}</Field>
          {ext.summary && <Field label="Summary">{ext.summary}</Field>}
          <Field label="Version">{ext.version || '-'}</Field>
          <Field label="Interface">{ext.interface || '-'}</Field>
          <Field label="Requires">{ext.requires.join(', ') || '-'}</Field>
          <Field label="Critical">{ext.critical ? 'Yes' : 'No'}</Field>
          <Field label="Reads">{ext.data?.reads || '-'}</Field>
          <Field label="Sends">{ext.data?.sends || '-'}</Field>
          <Field label="Adds">
            {providesLines(ext.provides).map((line) => (
              <Box component="span" key={line} sx={{ display: 'block' }}>
                {line}
              </Box>
            ))}
            {providesLines(ext.provides).length === 0 && '-'}
          </Field>
          <Field label="First seen">
            <RelativeDate value={ext.first_seen_at} />
          </Field>
          <Field label="Last seen">
            <RelativeDate value={ext.last_seen_at} />
          </Field>
          <Field label="Last changed">
            <RelativeDate value={ext.changed_at} />
          </Field>
        </Stack>
        <Typography variant="subtitle1" component="h3" sx={{ mt: 2, mb: 1 }}>
          Audit log
        </Typography>
        <ExtensionHistory key={ext.id} id={ext.id} />
      </>
    )}
  </Drawer>
);

// ============================================================
// Page
// ============================================================

export const ExtensionsAdmin: React.FC = () => {
  const { data, loading, error, refetch } = usePolling<ExtensionInfoList>(
    extensionApi.listExtensions,
    { interval: 0 }
  );
  const pushToast = useToast();
  const [change, setChange] = useState<Change | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [detailId, setDetailId] = useState<string | null>(null);

  const handleConfirm = async () => {
    if (!change) return;
    const { ext, enable } = change;
    setBusy(true);
    setFailure(null);
    try {
      if (enable) await extensionApi.enableExtension(ext.id);
      else await extensionApi.disableExtension(ext.id);
      pushToast(`${ext.name} is ${enable ? 'on' : 'off'}.`, 'success');
    } catch (err) {
      // For a 409 the message is Core's reason.
      const reason = err instanceof Error ? err.message : 'Unknown error.';
      setFailure(`Could not turn ${enable ? 'on' : 'off'} ${ext.name}: ${reason}`);
    } finally {
      // Also after an error: the request can have reached the server.
      setChange(null);
      setBusy(false);
      void refetch();
      void refreshExtensions();
    }
  };

  const extensions = data?.extensions ?? [];
  const detail = extensions.find((e) => e.id === detailId) ?? null;

  if (loading && !data) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', py: 4 }}>
        <CircularProgress aria-label="loading extensions" />
      </Box>
    );
  }

  return (
    <Box>
      {error && (
        <Alert severity="error" sx={{ mb: 2 }}>
          Failed to load extensions: {error.message}
        </Alert>
      )}
      {failure && (
        <Alert severity="error" sx={{ mb: 2 }} onClose={() => setFailure(null)}>
          {failure}
        </Alert>
      )}
      {data && (
        <Box sx={{ display: 'flex', justifyContent: 'flex-end', mb: 1 }}>
          <Tooltip title="Refresh extensions">
            <IconButton onClick={() => void refetch()} aria-label="refresh extensions">
              <RefreshIcon />
            </IconButton>
          </Tooltip>
        </Box>
      )}
      {data && extensions.length === 0 && (
        <EmptyState
          title="No extensions are installed."
          description="Extensions add features to NETMapper. See the docs."
          action={{ label: 'Open the docs', href: DOCS_HREF }}
        />
      )}
      {extensions.length > 0 && (
        <TableContainer component={Paper}>
          <Table size="small" aria-label="extensions">
            <TableHead>
              <TableRow>
                {[
                  'Name',
                  'Id',
                  'Version',
                  'On',
                  'State',
                  'Adds',
                  'Data',
                  'First seen',
                  'Last changed',
                  'Details',
                ].map((head) => (
                  <TableCell key={head} sx={{ fontWeight: 'bold' }}>
                    {head}
                  </TableCell>
                ))}
              </TableRow>
            </TableHead>
            <TableBody>
              {extensions.map((ext) => (
                <TableRow key={ext.id} hover>
                  <TableCell component="th" scope="row">
                    {ext.name}
                  </TableCell>
                  <TableCell>
                    <Typography variant="mono" component="span">
                      {ext.id}
                    </Typography>
                  </TableCell>
                  <TableCell>{ext.version || '-'}</TableCell>
                  <TableCell>
                    <Switch
                      checked={ext.enabled}
                      // One that is not installed can only be turned off.
                      disabled={busy || (!ext.installed && !ext.enabled)}
                      onChange={(_e, checked) => setChange({ ext, enable: checked })}
                      slotProps={{ input: { 'aria-label': `${ext.name} on` } }}
                    />
                  </TableCell>
                  <TableCell>
                    <StateChips ext={ext} />
                  </TableCell>
                  <TableCell sx={{ minWidth: 200 }}>
                    {providesLines(ext.provides).map((line) => (
                      <Typography key={line} variant="caption" sx={{ display: 'block' }}>
                        {line}
                      </Typography>
                    ))}
                    {providesLines(ext.provides).length === 0 && '-'}
                  </TableCell>
                  <TableCell sx={{ minWidth: 200 }}>
                    {ext.data ? (
                      <>
                        <Typography variant="caption" sx={{ display: 'block' }}>
                          Reads: {ext.data.reads}
                        </Typography>
                        <Typography variant="caption" sx={{ display: 'block' }}>
                          Sends: {ext.data.sends}
                        </Typography>
                      </>
                    ) : (
                      '-'
                    )}
                  </TableCell>
                  <TableCell>
                    <RelativeDate value={ext.first_seen_at} />
                  </TableCell>
                  <TableCell>
                    <RelativeDate value={ext.changed_at} />
                  </TableCell>
                  <TableCell>
                    <IconButton
                      size="small"
                      onClick={() => setDetailId(ext.id)}
                      aria-label={`details of ${ext.name}`}
                    >
                      <DetailsIcon fontSize="small" />
                    </IconButton>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      )}
      <ConfirmChangeDialog
        change={change}
        busy={busy}
        onConfirm={() => void handleConfirm()}
        onClose={() => setChange(null)}
      />
      <ExtensionDrawer ext={detail} onClose={() => setDetailId(null)} />
    </Box>
  );
};

export default ExtensionsAdmin;
