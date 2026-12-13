// Recent Tool Runs panel.
//
// Shows the current user's last N async network-tool runs from the
// `tool_runs` table - timestamps, status, parameters, and (when
// completed) the result inline behind a "View" chevron. Refreshes
// itself on a 5s poll so a run that completed in the background while
// the user was on another tab appears without manual reload.
//
// Per-user scoping is enforced server-side (/tools/runs filters to
// current_user.id). This component never asks for someone else's runs.

import React, { useState } from 'react';
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Alert,
  Box,
  Chip,
  CircularProgress,
  IconButton,
  Paper,
  Stack,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  ExpandMore as ExpandMoreIcon,
  Refresh as RefreshIcon,
  CheckCircleOutlined as DoneIcon,
  ErrorOutlined as ErrorIcon,
  HourglassEmpty as RunningIcon,
} from '@mui/icons-material';
import { formatDistanceToNow } from 'date-fns';
import { toolsApi } from '../services/api';
import { usePolling } from '../hooks/usePolling';
import type { ToolRun, ToolKind, ToolRunStatus } from '../types';

interface ToolRunsPanelProps {
  /** Optional kind filter - omit to show all kinds for the user. */
  kind?: ToolKind;
  /** Max rows to fetch. Defaults to 20. */
  limit?: number;
}

const STATUS_COLOR: Record<ToolRunStatus, 'default' | 'success' | 'error' | 'warning'> = {
  running: 'warning',
  done: 'success',
  error: 'error',
};

const STATUS_ICON: Record<ToolRunStatus, React.ReactElement> = {
  running: <RunningIcon fontSize="small" />,
  done: <DoneIcon fontSize="small" />,
  error: <ErrorIcon fontSize="small" />,
};

const formatDuration = (run: ToolRun): string => {
  if (!run.completed_at) return '...';
  const start = new Date(run.started_at).getTime();
  const end = new Date(run.completed_at).getTime();
  const seconds = Math.max(0, Math.round((end - start) / 100) / 10);
  return `${seconds.toFixed(1)}s`;
};

const formatParams = (params: Record<string, unknown>): string => {
  const entries = Object.entries(params).filter(([, v]) => v !== null && v !== undefined && v !== '');
  if (entries.length === 0) return '(no params)';
  return entries.map(([k, v]) => `${k}=${String(v)}`).join(', ');
};

const ToolRunRow: React.FC<{ run: ToolRun }> = ({ run }) => {
  const [expanded, setExpanded] = useState(false);
  return (
    <Accordion
      disableGutters
      expanded={expanded}
      onChange={() => setExpanded((v) => !v)}
      sx={{ mb: 1 }}
    >
      <AccordionSummary expandIcon={<ExpandMoreIcon />}>
        <Stack
          direction="row"
          spacing={1.5}
          sx={{
            alignItems: "center",
            width: '100%'
          }}>
          <Chip
            size="small"
            label={run.tool_kind}
            sx={{ fontFamily: 'monospace', minWidth: 80 }}
          />
          <Chip
            size="small"
            icon={STATUS_ICON[run.status]}
            label={run.status}
            color={STATUS_COLOR[run.status]}
          />
          <Box sx={{ flex: 1, minWidth: 0 }}>
            <Typography variant="body2" noWrap title={formatParams(run.params)}>
              {formatParams(run.params)}
            </Typography>
            <Typography variant="caption" sx={{
              color: "text.secondary"
            }}>
              Started {formatDistanceToNow(new Date(run.started_at), { addSuffix: true })}
              {' - '}
              {formatDuration(run)}
            </Typography>
          </Box>
        </Stack>
      </AccordionSummary>
      <AccordionDetails>
        {run.status === 'running' && (
          <Box
            sx={{
              display: "flex",
              alignItems: "center",
              gap: 1
            }}>
            <CircularProgress size={16} />
            <Typography variant="body2" sx={{
              color: "text.secondary"
            }}>
              Still running. This row will update when the background task completes.
            </Typography>
          </Box>
        )}
        {run.status === 'error' && (
          <Alert severity="error" sx={{ mb: 1 }}>
            {run.error_message || 'Unknown error'}
          </Alert>
        )}
        {run.status === 'done' && (
          <Box
            component="pre"
            sx={{
              m: 0,
              p: 1.5,
              bgcolor: 'action.hover',
              borderRadius: 1,
              overflow: 'auto',
              maxHeight: 280,
              fontSize: '0.75rem',
              fontFamily: 'monospace',
              whiteSpace: 'pre-wrap',
            }}
          >
            {JSON.stringify(run.result, null, 2)}
          </Box>
        )}
      </AccordionDetails>
    </Accordion>
  );
};

export const ToolRunsPanel: React.FC<ToolRunsPanelProps> = ({ kind, limit = 20 }) => {
  const { data: runs, loading, error, refetch } = usePolling<ToolRun[]>(
    () => toolsApi.listRuns({ limit, kind }),
    { interval: 5000, enabled: true },
  );

  return (
    <Paper sx={{ p: 2, mb: 3 }}>
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          mb: 1
        }}>
        <Typography variant="h6">
          Recent runs{kind ? ` (${kind})` : ''}
        </Typography>
        <Tooltip title="Refresh now">
          <span>
            <IconButton
              size="small"
              onClick={refetch}
              disabled={loading}
              aria-label="Refresh tool runs"
            >
              <RefreshIcon />
            </IconButton>
          </span>
        </Tooltip>
      </Box>
      {error && (
        <Alert severity="error" sx={{ mb: 1 }}>
          Failed to load recent runs: {error.message}
        </Alert>
      )}
      {loading && !runs && (
        <Box
          sx={{
            display: "flex",
            justifyContent: "center",
            py: 2
          }}>
          <CircularProgress size={24} />
        </Box>
      )}
      {runs && runs.length === 0 && (
        <Typography variant="body2" sx={{
          color: "text.secondary"
        }}>
          No runs yet. Kick off a network tool below and it will appear here.
        </Typography>
      )}
      {runs && runs.length > 0 && runs.map((r) => <ToolRunRow key={r.id} run={r} />)}
    </Paper>
  );
};
