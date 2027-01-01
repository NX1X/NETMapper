// ScanDiff page - scan diff view.
//
// Shows a two-scan picker at the top. Once both ids are selected the page
// calls GET /scans/{a}/diff/{b} via scanDiffApi and renders three side-by-
// side panels: Added (green), Removed (red), Moved (amber). A footer shows
// the unchanged device count.
//
// Scan list is fetched from GET /scan-history (existing backend endpoint,
// newest-first). A thin local wrapper calls it via fetch with
// credentials:'include' so we don't need to modify the shared api.ts file.
//
// Above the panels, a scope line shows which switches each scan covered
// ("All switches" for a full scan), and a note counts the devices on
// switches outside one of the scans (out_of_scope_count), which the diff
// leaves out. Switch names come from GET /switches; when that call fails,
// the ids are shown instead.
//
// Empty state: shown when no scan ids are selected.
// Error state: shown when the diff API call fails (with Retry button).

import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Paper,
  Typography,
} from '@mui/material';
import {
  AddCircleOutlineOutlined as AddedIcon,
  RemoveCircleOutlineOutlined as RemovedIcon,
  SwapHoriz as MovedIcon,
} from '@mui/icons-material';
import { DataGrid, type GridColDef } from '@mui/x-data-grid';
import { MONO_CLASS } from '../theme/tokens';
import { scanDiffApi, switchApi } from '../services/api';
import type {
  ScanDiffDevice,
  ScanDiffMoved,
  ScanDiffResponse,
  ScanDiffScan,
  ScanProgress,
} from '../types';
import { ScanDiffPicker, type ScanPickerValue } from '../components/ScanDiffPicker';
import { EmptyState } from '../components/EmptyState';
import { useStartScanAction } from '../hooks/useScanAction';

// ---------------------------------------------------------------------------
// Minimal local fetch for /scan-history (read-only, no CSRF needed).
// Uses credentials:'include' so the auth cookie is sent.
// ---------------------------------------------------------------------------
async function fetchScanHistory(limit = 100): Promise<ScanProgress[]> {
  const resp = await fetch(`/scan-history?limit=${limit}`, {
    credentials: 'include',
  });
  if (!resp.ok) {
    throw new Error(`Failed to load scan history (HTTP ${resp.status})`);
  }
  const rows = (await resp.json()) as Array<{
    id: number;
    scan_id: number;
    started_at: string;
    completed_at: string | null;
    status: string;
    trigger: string;
    switch_count: number | null;
    device_count: number | null;
    error_message: string | null;
  }>;
  // Map ScanHistoryResponse shape to ScanProgress shape (scan_id is shared).
  return rows.map((r) => ({
    scan_id: r.scan_id,
    status: r.status as ScanProgress['status'],
    trigger: r.trigger as ScanProgress['trigger'],
    started_at: r.started_at,
    completed_at: r.completed_at,
    switches_done: r.switch_count ?? 0,
    switches_total: r.switch_count ?? 0,
    device_count: r.device_count,
    percent: 100,
    error_message: r.error_message ?? null,
  }));
}

// ---------------------------------------------------------------------------
// Column definitions for each panel DataGrid.
// ---------------------------------------------------------------------------

const addedRemovedColumns: GridColDef<ScanDiffDevice>[] = [
  { field: 'mac_address', headerName: 'MAC', flex: 1, minWidth: 130, cellClassName: MONO_CLASS },
  { field: 'ip_address', headerName: 'IP', flex: 1, minWidth: 120, cellClassName: MONO_CLASS, valueGetter: (value) => value ?? '-' },
  { field: 'switch_name', headerName: 'Switch', flex: 1, minWidth: 120, valueGetter: (value) => value ?? '-' },
  { field: 'port', headerName: 'Port', flex: 0.7, minWidth: 80, cellClassName: MONO_CLASS, valueGetter: (value) => value ?? '-' },
];

const movedColumns: GridColDef<ScanDiffMoved>[] = [
  { field: 'mac_address', headerName: 'MAC', flex: 1, minWidth: 130, cellClassName: MONO_CLASS },
  {
    field: 'old_port',
    headerName: 'From Port',
    flex: 0.8,
    minWidth: 90,
    cellClassName: MONO_CLASS,
    valueGetter: (value) => value ?? '-',
  },
  {
    field: 'new_port',
    headerName: 'To Port',
    flex: 0.8,
    minWidth: 90,
    cellClassName: MONO_CLASS,
    valueGetter: (value) => value ?? '-',
  },
];

// Panel tone: the status fill as header band, the status colour for text
// and an icon, so the panel title is not told apart by colour alone.
type DiffTone = 'success' | 'error' | 'warning';

const TONE_ICON: Record<DiffTone, React.ReactElement> = {
  success: <AddedIcon fontSize="small" />,
  error: <RemovedIcon fontSize="small" />,
  warning: <MovedIcon fontSize="small" />,
};

// ---------------------------------------------------------------------------
// Panel component - one column (Added / Removed / Moved).
// ---------------------------------------------------------------------------
interface DiffPanelProps<R extends { id: number }> {
  title: string;
  count: number;
  rows: R[];
  columns: GridColDef<R>[];
  tone: DiffTone;
}

function DiffPanel<R extends { id: number }>({
  title,
  count,
  rows,
  columns,
  tone,
}: DiffPanelProps<R>) {
  return (
    <Paper
      variant="outlined"
      sx={{
        flex: '1 1 300px',
        minWidth: 280,
        display: 'flex',
        flexDirection: 'column',
        overflow: 'hidden',
      }}
    >
      <Box
        data-testid={`diff-panel-header-${tone}`}
        sx={{
          px: 2,
          py: 1,
          bgcolor: `${tone}.light`,
          color: `${tone}.main`,
          display: 'flex',
          alignItems: 'center',
          gap: 1,
        }}
      >
        {TONE_ICON[tone]}
        <Typography variant="subtitle2" component="h2" sx={{ color: 'inherit' }}>
          {title}
        </Typography>
        <Typography variant="subtitle2" component="span" sx={{ color: 'inherit' }}>
          ({count})
        </Typography>
      </Box>
      <Box sx={{ flex: 1, minHeight: 200 }}>
        <DataGrid<R>
          rows={rows}
          columns={columns}
          density="compact"
          disableRowSelectionOnClick
          hideFooterSelectedRowCount
          pageSizeOptions={[10, 25, 50]}
          initialState={{ pagination: { paginationModel: { pageSize: 10 } } }}
          sx={{ border: 0 }}
        />
      </Box>
    </Paper>
  );
}

// ---------------------------------------------------------------------------
// Scope summary - which switches each scan covered.
// ---------------------------------------------------------------------------

// At most this many switch names per scan; the rest become "and N more".
const SCOPE_NAMES_MAX = 6;

/** "All switches", or the covered switch names (ids when a name is unknown). */
function scopeLabel(
  switchIds: number[] | null | undefined,
  names: ReadonlyMap<number, string>,
): string {
  if (switchIds == null) return 'All switches';
  if (switchIds.length === 0) return 'No switches';
  const shown = switchIds
    .slice(0, SCOPE_NAMES_MAX)
    .map((id) => names.get(id) ?? `Switch #${id}`);
  const rest = switchIds.length - shown.length;
  return rest > 0 ? `${shown.join(', ')} and ${rest} more` : shown.join(', ');
}

interface ScopeSummaryProps {
  scanA: ScanDiffScan;
  scanB: ScanDiffScan;
  outOfScope: number;
  names: ReadonlyMap<number, string>;
}

function ScopeSummary({ scanA, scanB, outOfScope, names }: ScopeSummaryProps) {
  const rows: Array<[string, ScanDiffScan]> = [
    ['Scan A', scanA],
    ['Scan B', scanB],
  ];
  return (
    <Box sx={{ mb: 2 }}>
      <Paper variant="outlined" sx={{ px: 2, py: 1.5 }} data-testid="scan-scope">
        <Typography variant="subtitle2" component="h2" sx={{ mb: 0.5 }}>
          Switches covered
        </Typography>
        {rows.map(([label, scan]) => (
          <Typography
            key={label}
            variant="body2"
            data-testid={`scan-scope-${label === 'Scan A' ? 'a' : 'b'}`}
            sx={{ color: 'text.secondary' }}
          >
            <Box component="span" sx={{ color: 'text.primary', fontWeight: 500 }}>
              {label}:
            </Box>{' '}
            {scopeLabel(scan.switch_ids, names)}
          </Typography>
        ))}
      </Paper>
      {outOfScope > 0 && (
        <Alert severity="info" sx={{ mt: 1 }} data-testid="out-of-scope-note">
          {outOfScope === 1
            ? '1 device on a switch outside one of the scans is left out.'
            : `${outOfScope} devices on switches outside one of the scans are left out.`}{' '}
          The other scan did not look at that switch, so the device is not listed
          as added or removed.
        </Alert>
      )}
    </Box>
  );
}

// ---------------------------------------------------------------------------
// Main page component.
// ---------------------------------------------------------------------------
interface ScanDiffProps {
  /** Optional initial ids injected when navigating from the Schedules page. */
  initialAId?: number | null;
  initialBId?: number | null;
}

export const ScanDiff: React.FC<ScanDiffProps> = ({
  initialAId = null,
  initialBId = null,
}) => {
  const [pickerValue, setPickerValue] = useState<ScanPickerValue>({
    aId: initialAId,
    bId: initialBId,
  });
  // "Start Scan" for the empty state (undefined without scan:trigger).
  const scanAction = useStartScanAction();

  // Scan history for the picker selects.
  const [scans, setScans] = useState<ScanProgress[]>([]);
  const [scansLoading, setScansLoading] = useState(true);
  const [scansError, setScansError] = useState<string | null>(null);

  // Diff result state.
  const [diffResult, setDiffResult] = useState<ScanDiffResponse | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [diffError, setDiffError] = useState<string | null>(null);

  // Switch names for the scope line. A failed load leaves the map empty;
  // the scope line then shows switch ids.
  const [switchNames, setSwitchNames] = useState<ReadonlyMap<number, string>>(
    () => new Map(),
  );
  useEffect(() => {
    let cancelled = false;
    switchApi
      .getAll()
      .then((rows) => {
        if (!cancelled) {
          setSwitchNames(new Map(rows.map((s) => [s.id, s.name || s.ip_address])));
        }
      })
      .catch(() => {
        /* names are optional; ids are shown instead */
      });
    return () => { cancelled = true; };
  }, []);

  // Load scan history once on mount.
  useEffect(() => {
    let cancelled = false;
    setScansLoading(true);
    setScansError(null);
    fetchScanHistory(100)
      .then((rows) => {
        if (!cancelled) {
          setScans(rows);
          setScansLoading(false);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setScansError(err instanceof Error ? err.message : 'Failed to load scans');
          setScansLoading(false);
        }
      });
    return () => { cancelled = true; };
  }, []);

  // Trigger the diff on mount when both initial ids are provided.
  useEffect(() => {
    if (initialAId !== null && initialBId !== null) {
      fetchDiff(initialAId, initialBId);
    }
    // Only run on mount; fetchDiff is stable (useCallback with no deps).
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Fetch diff whenever both ids are set.
  const fetchDiff = useCallback((aId: number, bId: number) => {
    setDiffLoading(true);
    setDiffError(null);
    setDiffResult(null);
    scanDiffApi
      .diff(aId, bId)
      .then((result) => {
        setDiffResult(result);
        setDiffLoading(false);
      })
      .catch((err: unknown) => {
        setDiffError(err instanceof Error ? err.message : 'Failed to load diff');
        setDiffLoading(false);
      });
  }, []);

  const handlePickerChange = (next: ScanPickerValue) => {
    setPickerValue(next);
    if (next.aId !== null && next.bId !== null) {
      fetchDiff(next.aId, next.bId);
    } else {
      setDiffResult(null);
      setDiffError(null);
    }
  };

  const handleRetry = () => {
    if (pickerValue.aId !== null && pickerValue.bId !== null) {
      fetchDiff(pickerValue.aId, pickerValue.bId);
    }
  };

  return (
    <Box>
      <Box sx={{ mb: 2 }}>
        <Typography variant="h4" component="h1">
          Compare Scans
        </Typography>
        <Typography variant="body2" sx={{
          color: "text.secondary"
        }}>
          Select two scans to see what changed between them: added, removed, and moved devices.
        </Typography>
      </Box>
      {scansError && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {scansError}
        </Alert>
      )}
      {scansLoading ? (
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 2 }}>
          <CircularProgress size={18} />
          <Typography variant="body2" sx={{
            color: "text.secondary"
          }}>
            Loading scan history...
          </Typography>
        </Box>
      ) : (
        <ScanDiffPicker
          value={pickerValue}
          onChange={handlePickerChange}
          scans={scans}
        />
      )}
      {/* Empty state: fewer than two scans in the history, or no pair picked */}
      {!diffLoading && !diffResult && !diffError && (
        !scansLoading && !scansError && scans.length < 2 ? (
          <EmptyState
            drawing="scan"
            title={scans.length === 0 ? 'No scans yet' : 'Only one scan so far'}
            description={
              scans.length === 0
                ? 'A comparison needs two scans. Each scan adds a row to the scan history.'
                : 'Run one more scan, then compare the two.'
            }
            action={scanAction}
          />
        ) : (
          <EmptyState
            compact
            drawing="scan"
            title="Pick two scans"
            description="Select Scan A and Scan B above to compare them."
          />
        )
      )}
      {/* Loading diff */}
      {diffLoading && (
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: 200 }}>
          <CircularProgress />
        </Box>
      )}
      {/* Error state */}
      {diffError && !diffLoading && (
        <Alert
          severity="error"
          action={
            <Button size="small" color="inherit" onClick={handleRetry}>
              Retry
            </Button>
          }
          sx={{ mb: 2 }}
        >
          {diffError}
        </Alert>
      )}
      {/* Diff results */}
      {diffResult && !diffLoading && (
        <Box>
          <ScopeSummary
            scanA={diffResult.scan_a}
            scanB={diffResult.scan_b}
            outOfScope={diffResult.out_of_scope_count ?? 0}
            names={switchNames}
          />
          <Box
            sx={{
              display: 'flex',
              gap: 2,
              flexWrap: 'wrap',
              alignItems: 'stretch',
              mb: 2,
            }}
          >
            <DiffPanel<ScanDiffDevice>
              title="Added"
              count={diffResult.added.length}
              rows={diffResult.added}
              columns={addedRemovedColumns}
              tone="success"
            />
            <DiffPanel<ScanDiffDevice>
              title="Removed"
              count={diffResult.removed.length}
              rows={diffResult.removed}
              columns={addedRemovedColumns}
              tone="error"
            />
            <DiffPanel<ScanDiffMoved>
              title="Moved"
              count={diffResult.moved.length}
              rows={diffResult.moved}
              columns={movedColumns}
              tone="warning"
            />
          </Box>

          <Typography
            variant="body2"
            data-testid="unchanged-count"
            sx={{
              color: "text.secondary"
            }}
          >
            Unchanged: {diffResult.unchanged_count} devices.
          </Typography>
        </Box>
      )}
    </Box>
  );
};
