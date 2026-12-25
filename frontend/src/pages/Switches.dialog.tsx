// ImportDialog - batch credential import for Switches.
// Extracted from Switches.tsx to reduce file size.

import React, { useRef, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControl,
  InputLabel,
  LinearProgress,
  MenuItem,
  Paper,
  Select,
  Snackbar,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  Download as DownloadIcon,
  FileUpload as FileUploadIcon,
} from '@mui/icons-material';
import { switchImportApi, ApiError } from '../services/api';
import type { ImportResponse, ImportRow } from '../types';

// Same origin by default, like services/client.ts: nginx proxies the API.
const API_BASE_URL = import.meta.env.VITE_API_URL || '';

// Infer the Content-Type from the chosen file's extension.
function inferContentType(filename: string): string | null {
  const lower = filename.toLowerCase();
  if (lower.endsWith('.csv')) return 'text/csv';
  if (lower.endsWith('.json')) return 'application/json';
  if (lower.endsWith('.yaml') || lower.endsWith('.yml')) return 'application/yaml';
  return null;
}

// Row edge colour keyed by action value: theme palette paths, so the edge
// follows light and dark mode. The Action chip carries the word.
const ROW_EDGE: Record<string, string> = {
  add: 'success.main',
  update: 'info.main',
  skip: 'divider',
  error: 'error.main',
};

// Chip colour for each action.
const ACTION_CHIP_COLOR: Record<string, 'success' | 'info' | 'default' | 'error'> = {
  add: 'success',
  update: 'info',
  skip: 'default',
  error: 'error',
};

export interface ImportDialogProps {
  open: boolean;
  onClose: () => void;
  onImported: () => void; // called after a successful commit to refresh the table
}

export const ImportDialog: React.FC<ImportDialogProps> = ({
  open,
  onClose,
  onImported,
}) => {
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [fileName, setFileName] = useState<string | null>(null);
  const [fileContent, setFileContent] = useState<string | null>(null);
  const [contentType, setContentType] = useState<string | null>(null);
  const [onConflict, setOnConflict] = useState<string>('error');
  const [preview, setPreview] = useState<ImportResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const resetFileState = () => {
    setFileName(null);
    setFileContent(null);
    setContentType(null);
    setPreview(null);
    setErrorBanner(null);
  };

  const handleClose = () => {
    resetFileState();
    setOnConflict('error');
    onClose();
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const ct = inferContentType(file.name);
    if (!ct) {
      setErrorBanner(
        `Unsupported file type "${file.name}". Please choose a .csv, .json, .yaml, or .yml file.`,
      );
      if (fileInputRef.current) fileInputRef.current.value = '';
      return;
    }

    setErrorBanner(null);
    setPreview(null);
    setFileName(file.name);
    setContentType(ct);

    try {
      const text = await file.text();
      setFileContent(text);
    } catch {
      setErrorBanner('Failed to read the selected file.');
      resetFileState();
    }
  };

  const handleDryRun = async () => {
    if (!fileContent || !contentType) return;
    setLoading(true);
    setErrorBanner(null);
    setPreview(null);
    try {
      const result = await switchImportApi.dryRun(fileContent, contentType, onConflict);
      setPreview(result);
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 403) {
          setErrorBanner('You do not have permission to import switches.');
        } else {
          setErrorBanner(err.message);
        }
      } else {
        setErrorBanner("Couldn't reach the server. Check your connection and try again.");
      }
    } finally {
      setLoading(false);
    }
  };

  const handleCommit = async () => {
    if (!fileContent || !contentType || !preview) return;
    setLoading(true);
    setErrorBanner(null);
    try {
      const result = await switchImportApi.commit(fileContent, contentType, onConflict);
      const { added, updated } = result.summary;
      const parts: string[] = [];
      if (added > 0) parts.push(`${added} added`);
      if (updated > 0) parts.push(`${updated} updated`);
      setSuccessMsg(`Import successful: ${parts.join(', ') || 'no changes'}`);
      handleClose();
      onImported();
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 403) {
          setErrorBanner('You do not have permission to import switches.');
        } else {
          setErrorBanner(err.message);
        }
      } else {
        setErrorBanner("Couldn't reach the server. Check your connection and try again.");
      }
    } finally {
      setLoading(false);
    }
  };

  const canCommit =
    preview !== null &&
    preview.summary.failed === 0 &&
    preview.summary.total > 0 &&
    preview.summary.added + preview.summary.updated + preview.summary.skipped > 0;

  const commitDisabledReason = preview
    ? preview.summary.failed > 0
      ? `Fix the ${preview.summary.failed} failed row${preview.summary.failed !== 1 ? 's' : ''} first`
      : preview.summary.total === 0
        ? 'Nothing to import'
        : null
    : 'Run a dry-run preview first';

  return (
    <>
      <Dialog open={open} onClose={handleClose} maxWidth="md" fullWidth>
        <DialogTitle>
          <Box
            sx={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center"
            }}>
            <span>Import Switches</span>
            <Tooltip title="Download CSV template (no auth required)">
              <a
                href={`${API_BASE_URL}/switches/import/template.csv`}
                download="netmapper-switches-template.csv"
                style={{ textDecoration: 'none' }}
              >
                <Button
                  size="small"
                  startIcon={<DownloadIcon />}
                  variant="outlined"
                  tabIndex={-1}
                >
                  CSV template
                </Button>
              </a>
            </Tooltip>
          </Box>
        </DialogTitle>

        <DialogContent>
          {loading && <LinearProgress sx={{ mb: 2 }} />}

          {errorBanner && (
            <Alert severity="error" sx={{ mb: 2 }} onClose={() => setErrorBanner(null)}>
              {errorBanner}
            </Alert>
          )}

          <Stack spacing={2} sx={{ mt: 1 }}>
            {/* File picker */}
            <Box>
              <input
                ref={fileInputRef}
                type="file"
                accept=".csv,.json,.yaml,.yml"
                style={{ display: 'none' }}
                onChange={handleFileChange}
              />
              <Stack direction="row" spacing={2} sx={{
                alignItems: "center"
              }}>
                <Button
                  variant="outlined"
                  startIcon={<FileUploadIcon />}
                  onClick={() => fileInputRef.current?.click()}
                >
                  Choose file
                </Button>
                <Typography variant="body2" sx={{
                  color: "text.secondary"
                }}>
                  {fileName
                    ? `${fileName} (${contentType})`
                    : 'No file selected - accepts .csv, .json, .yaml, .yml'}
                </Typography>
              </Stack>
            </Box>

            {/* on_conflict selector */}
            <FormControl size="small" sx={{ minWidth: 260 }}>
              <InputLabel>On conflict (existing IP)</InputLabel>
              <Select
                value={onConflict}
                label="On conflict (existing IP)"
                onChange={(e) => {
                  setOnConflict(e.target.value);
                  setPreview(null);
                }}
              >
                <MenuItem value="error">
                  error - fail rows with existing IP (default)
                </MenuItem>
                <MenuItem value="skip">
                  skip - leave existing rows unchanged
                </MenuItem>
                <MenuItem value="update">
                  update - overwrite existing rows in place
                </MenuItem>
              </Select>
            </FormControl>

            {/* Dry-run preview */}
            {preview && (
              <Box>
                <Stack
                  direction="row"
                  spacing={1}
                  sx={{
                    flexWrap: "wrap",
                    mb: 1
                  }}>
                  <Chip
                    label={`${preview.summary.added} to add`}
                    color="success"
                    size="small"
                    variant={preview.summary.added > 0 ? 'filled' : 'outlined'}
                  />
                  <Chip
                    label={`${preview.summary.updated} to update`}
                    color="info"
                    size="small"
                    variant={preview.summary.updated > 0 ? 'filled' : 'outlined'}
                  />
                  <Chip
                    label={`${preview.summary.skipped} to skip`}
                    color="default"
                    size="small"
                    variant={preview.summary.skipped > 0 ? 'filled' : 'outlined'}
                  />
                  <Chip
                    label={`${preview.summary.failed} failed`}
                    color="error"
                    size="small"
                    variant={preview.summary.failed > 0 ? 'filled' : 'outlined'}
                  />
                </Stack>

                <Paper variant="outlined" sx={{ maxHeight: 320, overflow: 'auto' }}>
                  <Table size="small" stickyHeader>
                    <TableHead>
                      <TableRow>
                        <TableCell sx={{ fontWeight: 600 }}>Line</TableCell>
                        <TableCell sx={{ fontWeight: 600 }}>Name</TableCell>
                        <TableCell sx={{ fontWeight: 600 }}>IP</TableCell>
                        <TableCell sx={{ fontWeight: 600 }}>Device type</TableCell>
                        <TableCell sx={{ fontWeight: 600 }}>Port</TableCell>
                        <TableCell sx={{ fontWeight: 600 }}>Action</TableCell>
                        <TableCell sx={{ fontWeight: 600 }}>Error</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {preview.rows.map((row: ImportRow) => (
                        <TableRow
                          key={row.line_no}
                          sx={{
                            '& > td:first-of-type': {
                              borderLeft: '3px solid',
                              borderLeftColor: ROW_EDGE[row.action] ?? 'divider',
                            },
                          }}
                        >
                          <TableCell>{row.line_no}</TableCell>
                          <TableCell>{row.name ?? '-'}</TableCell>
                          <TableCell sx={{ typography: 'mono' }}>{row.ip_address ?? '-'}</TableCell>
                          <TableCell>{row.device_type ?? '-'}</TableCell>
                          <TableCell>{row.port ?? '-'}</TableCell>
                          <TableCell>
                            <Chip
                              label={row.action}
                              color={ACTION_CHIP_COLOR[row.action] ?? 'default'}
                              size="small"
                            />
                          </TableCell>
                          <TableCell>
                            {row.error ? (
                              <Typography variant="caption" color="error">
                                {row.error}
                              </Typography>
                            ) : (
                              '-'
                            )}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </Paper>
              </Box>
            )}
          </Stack>
        </DialogContent>

        <DialogActions>
          <Button onClick={handleClose} disabled={loading}>
            Cancel
          </Button>
          <Button
            onClick={handleDryRun}
            variant="outlined"
            disabled={!fileContent || loading}
          >
            Dry-run preview
          </Button>
          <Tooltip
            title={!canCommit && commitDisabledReason ? commitDisabledReason : ''}
            disableHoverListener={canCommit}
          >
            <span>
              <Button
                onClick={handleCommit}
                variant="contained"
                disabled={!canCommit || loading}
              >
                Commit{' '}
                {preview && canCommit
                  ? `${preview.summary.added + preview.summary.updated} rows`
                  : ''}
              </Button>
            </span>
          </Tooltip>
        </DialogActions>
      </Dialog>
      {/* Success snackbar - lives outside the dialog so it survives dialog close */}
      <Snackbar
        open={successMsg !== null}
        autoHideDuration={5000}
        onClose={() => setSuccessMsg(null)}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }}
      >
        <Alert onClose={() => setSuccessMsg(null)} severity="success">
          {successMsg}
        </Alert>
      </Snackbar>
    </>
  );
};
