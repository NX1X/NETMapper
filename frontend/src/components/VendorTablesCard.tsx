// Vendor lookup tables card (Settings > Advanced, admin only).
//
// Shows where each IEEE vendor table in use comes from (an admin upload,
// the IEEE download, or the snapshot that ships with NETMapper), its date
// and its size. Lookups use the longest match first: MA-S (36-bit), then
// MA-M (28-bit), then MA-L (24-bit).
//
// Reads GET /system/oui-stats. Upload (POST /system/oui/upload), remove an
// upload (DELETE /system/oui/upload/{registry}) and "Refresh from IEEE"
// (POST /system/oui/refresh) are admin + CSRF; the API client sends the
// CSRF header. A host with no internet uploads the IEEE files here.

import React, { useEffect, useRef, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  Divider,
  Paper,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Typography,
} from '@mui/material';
import {
  CloudDownload as CloudDownloadIcon,
  Delete as DeleteIcon,
  UploadFile as UploadFileIcon,
} from '@mui/icons-material';
import { systemApi } from '../services/api';
import type { OuiTableStatus } from '../types';
import { absoluteDate } from '../utils/relativeDate';

const SOURCE_LABEL: Record<OuiTableStatus['source'], string> = {
  uploaded: 'Uploaded',
  downloaded: 'IEEE download',
  bundled: 'Bundled snapshot',
  none: 'Not loaded',
};

const SOURCE_COLOR: Record<OuiTableStatus['source'], 'success' | 'info' | 'default' | 'warning'> = {
  uploaded: 'success',
  downloaded: 'info',
  bundled: 'default',
  none: 'warning',
};

/** A snapshot date is a plain day ("2026-12-26"); show it as it is. */
function formatDate(value: string | null): string {
  if (!value) return '-';
  if (/^\d{4}-\d{2}-\d{2}$/.test(value)) return value;
  return absoluteDate(value) || value;
}

function errorText(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

type Notice = { severity: 'success' | 'error' | 'warning'; text: string };

export const VendorTablesCard: React.FC = () => {
  const [tables, setTables] = useState<OuiTableStatus[] | null>(null);
  const [refreshAvailable, setRefreshAvailable] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [busy, setBusy] = useState<'upload' | 'refresh' | 'remove' | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const alive = useRef(true);

  useEffect(() => {
    alive.current = true;
    void (async () => {
      try {
        const res = await systemApi.getOUIStats();
        if (!alive.current) return;
        setTables(res.oui_database.tables);
        setRefreshAvailable(Boolean(res.oui_database.refresh_available));
      } catch (err) {
        if (alive.current) setLoadError(errorText(err, 'Could not load the vendor tables.'));
      }
    })();
    return () => {
      alive.current = false;
    };
  }, []);

  const onFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    // Clear the input so picking the same file again fires onChange.
    e.target.value = '';
    if (!file) return;
    setBusy('upload');
    setNotice(null);
    try {
      const res = await systemApi.uploadOuiTable(file);
      if (!alive.current) return;
      setTables(res.tables);
      setNotice({
        severity: 'success',
        text: `Uploaded ${res.registry} table: ${res.entries.toLocaleString()} entries.`,
      });
    } catch (err) {
      if (alive.current) setNotice({ severity: 'error', text: errorText(err, 'Upload failed.') });
    } finally {
      if (alive.current) setBusy(null);
    }
  };

  const onRefresh = async () => {
    setBusy('refresh');
    setNotice(null);
    try {
      const res = await systemApi.refreshOuiTables();
      if (!alive.current) return;
      setTables(res.tables);
      const failed = res.results.filter((r) => !r.ok);
      setNotice(
        failed.length === 0
          ? { severity: 'success', text: 'Downloaded all three tables from the IEEE.' }
          : {
              severity: failed.length === res.results.length ? 'error' : 'warning',
              text:
                'Not updated: ' +
                failed.map((r) => `${r.registry} (${r.message})`).join(', ') +
                '. The current tables stay in use.',
            }
      );
    } catch (err) {
      if (alive.current) setNotice({ severity: 'error', text: errorText(err, 'Refresh failed.') });
    } finally {
      if (alive.current) setBusy(null);
    }
  };

  const onRemove = async (registry: string) => {
    setBusy('remove');
    setNotice(null);
    try {
      const res = await systemApi.removeOuiUpload(registry);
      if (!alive.current) return;
      setTables(res.tables);
      setNotice({ severity: 'success', text: `Removed the uploaded ${registry} table.` });
    } catch (err) {
      if (alive.current) setNotice({ severity: 'error', text: errorText(err, 'Remove failed.') });
    } finally {
      if (alive.current) setBusy(null);
    }
  };

  const snapshotDate = tables?.find((t) => t.bundled_date)?.bundled_date ?? null;

  return (
    <Paper sx={{ p: 2, mb: 2 }} variant="outlined" data-testid="vendor-tables-card">
      <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
        Vendor lookup tables
      </Typography>
      <Divider sx={{ my: 1 }} />
      <Typography variant="body2" color="text.secondary">
        Device vendors come from the IEEE MAC address registries. The longest
        match wins: MA-S (36-bit), then MA-M (28-bit), then MA-L (24-bit). An
        uploaded file wins over the IEEE download, and the download over the
        snapshot that ships with NETMapper
        {snapshotDate ? ` (IEEE data of ${snapshotDate})` : ''}. With no
        internet access, upload <code>oui.txt</code>, <code>mam.txt</code> and{' '}
        <code>oui36.txt</code> (or the CSV versions) from standards-oui.ieee.org,
        one file at a time. Maximum 10 MB per file.
      </Typography>

      {loadError && (
        <Alert severity="error" sx={{ mt: 1 }}>
          {loadError}
        </Alert>
      )}
      {notice && (
        <Alert severity={notice.severity} sx={{ mt: 1 }} onClose={() => setNotice(null)}>
          {notice.text}
        </Alert>
      )}

      {tables && (
        <Box sx={{ overflowX: 'auto', mt: 1 }}>
          <Table size="small" aria-label="Vendor lookup tables">
            <TableHead>
              <TableRow>
                <TableCell>Registry</TableCell>
                <TableCell>Source</TableCell>
                <TableCell>Date</TableCell>
                <TableCell align="right">Entries</TableCell>
                <TableCell />
              </TableRow>
            </TableHead>
            <TableBody>
              {tables.map((t) => (
                <TableRow key={t.registry} data-testid={`oui-row-${t.registry}`}>
                  <TableCell>
                    {t.registry} ({t.prefix_bits}-bit)
                  </TableCell>
                  <TableCell>
                    <Chip
                      size="small"
                      label={SOURCE_LABEL[t.source] ?? t.source}
                      color={SOURCE_COLOR[t.source] ?? 'default'}
                      variant="outlined"
                    />
                    {t.source === 'uploaded' && t.file_name && (
                      <Typography variant="caption" color="text.secondary" sx={{ ml: 1 }}>
                        {t.file_name}
                      </Typography>
                    )}
                  </TableCell>
                  <TableCell>{formatDate(t.updated_at)}</TableCell>
                  <TableCell align="right">{t.entries.toLocaleString()}</TableCell>
                  <TableCell align="right">
                    {t.has_upload && (
                      <Button
                        size="small"
                        color="error"
                        startIcon={<DeleteIcon />}
                        disabled={busy !== null}
                        onClick={() => void onRemove(t.registry)}
                        aria-label={`Remove uploaded ${t.registry} table`}
                      >
                        Remove upload
                      </Button>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Box>
      )}

      <Box sx={{ display: 'flex', gap: 1, mt: 1.5, flexWrap: 'wrap' }}>
        <Button
          variant="outlined"
          size="small"
          startIcon={<UploadFileIcon />}
          disabled={busy !== null}
          onClick={() => fileInputRef.current?.click()}
        >
          {busy === 'upload' ? 'Uploading...' : 'Upload IEEE file'}
        </Button>
        {refreshAvailable && (
          <Button
            variant="outlined"
            size="small"
            startIcon={<CloudDownloadIcon />}
            disabled={busy !== null}
            onClick={() => void onRefresh()}
          >
            {busy === 'refresh' ? 'Downloading...' : 'Refresh from IEEE'}
          </Button>
        )}
        <input
          ref={fileInputRef}
          type="file"
          accept=".txt,.csv,text/plain,text/csv"
          style={{ display: 'none' }}
          onChange={(e) => void onFileChange(e)}
          aria-label="Choose IEEE registry file"
          data-testid="oui-file-input"
        />
      </Box>
    </Paper>
  );
};

export default VendorTablesCard;
