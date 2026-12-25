// Statistics page - read-only network metrics from /stats/*.
//
// Three sections (matched to the backend /stats/inventory, /stats/switches,
// /stats/alerts endpoints):
//   1. Inventory - summary counts, churn timeline, top vendors, OS families
//   2. Switches  - per-switch operational health
//   3. Alerts    - volume per day, severity / type breakdown, MTTR
//
// Polls every 30s. Heavier read than the Dashboard so we don't hammer it.

import React from 'react';
import {
  Box,
  Chip,
  CircularProgress,
  Paper,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Tooltip,
  Typography,
} from '@mui/material';
import { EmptyState } from '../components/EmptyState';
import { StatCard } from '../components/StatCard';
import { FeatureHint } from '../components/FeatureHint';
import { PieLegend } from '../components/PieLegend';
import {
  BarChart,
  Bar,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  PieChart,
  Pie,
  ResponsiveContainer,
  Tooltip as ChartTooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { formatDistanceToNow } from 'date-fns';
import { statsApi } from '../services/api';
import { usePolling } from '../hooks/usePolling';
import { useChartTooltipStyle } from '../hooks/useChartTooltipStyle';
import { usePermissions } from '../hooks/usePermissions';
import { useStartScanAction } from '../hooks/useScanAction';
import { SERIES_DASH, useDataviz, type ChartStyle } from '../theme/dataviz';
import type {
  StatsInventory,
  StatsSwitches,
  StatsAlerts,
} from '../types';

// Severity bars use the status colours; each bar is also named on the axis.
function severityColor(dv: ChartStyle, severity: string): string {
  if (severity === 'critical' || severity === 'error') return dv.status.down;
  if (severity === 'warning') return dv.status.warn;
  if (severity === 'info') return dv.status.new;
  return dv.secondary;
}

// ---------------------------------------------------------------------------
// Inventory section
// ---------------------------------------------------------------------------

const InventorySection: React.FC = () => {
  const { data, loading, error } = usePolling<StatsInventory>(
    () => statsApi.inventory(14),
    { interval: 30000, enabled: true },
  );
  const tooltipStyle = useChartTooltipStyle();
  const { can } = usePermissions();
  // "Start Scan" for the empty charts (undefined without scan:trigger).
  const scanAction = useStartScanAction();
  const dv = useDataviz();

  if (loading && !data) {
    return (
      <Box
        sx={{
          display: "flex",
          justifyContent: "center",
          py: 4
        }}><CircularProgress /></Box>
    );
  }
  if (error) {
    return <EmptyState variant="error" title="Couldn't load inventory stats" description={error.message} />;
  }
  if (!data) return null;

  return (
    <Box>
      <Typography variant="h5" sx={{
        mb: 2
      }}>Inventory</Typography>
      {/* Summary counts */}
      <Stack
        direction="row"
        spacing={3}
        sx={{
          mb: 3,
          flexWrap: "wrap"
        }}>
        <Box sx={{ flex: 1, minWidth: 160 }}>
          <StatCard title="Total devices" value={data.summary.total} />
        </Box>
        <Box sx={{ flex: 1, minWidth: 160 }}>
          <StatCard title="Active" value={data.summary.active} />
        </Box>
        <Box sx={{ flex: 1, minWidth: 160 }}>
          <StatCard title="Inactive" value={data.summary.inactive} />
        </Box>
      </Stack>
      {/* Churn timeline */}
      <Paper sx={{ p: 2, mb: 3, height: 'clamp(380px, 50vh, 600px)' }}>
        <Typography variant="h6" sx={{
          mb: 1
        }}>Churn (last 14 days)</Typography>
        <ResponsiveContainer width="100%" height="90%">
          <LineChart data={data.churn_by_day}>
            <CartesianGrid {...dv.grid} />
            <XAxis dataKey="date" angle={-30} textAnchor="end" height={60} {...dv.axis} />
            <YAxis {...dv.axis} />
            <ChartTooltip {...tooltipStyle} />
            <Legend {...dv.legend} />
            {/* Status lines keep their status colour; each line also has its own dash. */}
            <Line type="monotone" dataKey="new" stroke={dv.status.new} strokeWidth={2} strokeDasharray={SERIES_DASH[0]} name="New" />
            <Line type="monotone" dataKey="moved" stroke={dv.series[2]} strokeWidth={2} strokeDasharray={SERIES_DASH[1]} name="Moved" />
            <Line type="monotone" dataKey="ip_changed" stroke={dv.series[4]} strokeWidth={2} strokeDasharray={SERIES_DASH[2]} name="IP changed" />
            <Line type="monotone" dataKey="offline" stroke={dv.status.down} strokeWidth={2} strokeDasharray={SERIES_DASH[3]} name="Offline" />
            <Line type="monotone" dataKey="online" stroke={dv.status.ok} strokeWidth={2} strokeDasharray={SERIES_DASH[4]} name="Online" />
          </LineChart>
        </ResponsiveContainer>
      </Paper>
      {/* Vendor + OS family */}
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={3} sx={{
        mb: 3
      }}>
        <Paper sx={{ p: 2, flex: 1, height: 'clamp(420px, 60vh, 780px)' }}>
          <Typography variant="h6" sx={{
            mb: 1
          }}>
            Top vendors ({data.top_vendors.length} total)
          </Typography>
          {data.top_vendors.length === 0 ? (
            <EmptyState
              compact
              drawing="chart"
              title="No vendor data yet"
              description={
                can('scan:trigger')
                  ? 'Run a scan to see which vendors are on your network.'
                  : 'It appears after the next scan.'
              }
              action={scanAction}
            />
          ) : (
            <ResponsiveContainer width="100%" height="90%">
              <BarChart data={data.top_vendors.slice(0, 15)}>
                <CartesianGrid {...dv.grid} />
                <XAxis dataKey="vendor" angle={-45} textAnchor="end" height={110} {...dv.axis} />
                <YAxis {...dv.axis} />
                <ChartTooltip {...tooltipStyle} />
                <Bar dataKey="count" fill={dv.primary} name="Device count" />
              </BarChart>
            </ResponsiveContainer>
          )}
        </Paper>
        <Paper sx={{ p: 2, flex: 1, height: 'clamp(420px, 60vh, 780px)' }}>
          <Typography variant="h6" sx={{
            mb: 1
          }}>OS families</Typography>
          {data.os_families.length === 0 ? (
            <EmptyState
              compact
              drawing="chart"
              title="No OS data yet"
              description={
                can('scan:trigger')
                  ? 'Run a scan to populate device classification.'
                  : 'It appears after the next scan.'
              }
              action={scanAction}
            />
          ) : (
            <Box
              data-testid="stats-os-families-chart"
              sx={{
                height: '90%',
                display: 'flex',
                flexDirection: { xs: 'column', sm: 'row' },
                alignItems: 'center',
                gap: 2,
              }}
            >
              <Box
                role="img"
                aria-label="Pie chart: OS families distribution"
                sx={{ flex: '1 1 auto', minWidth: 0, width: '100%', height: { xs: 260, sm: '100%' } }}
              >
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={data.os_families}
                      dataKey="count"
                      nameKey="os_family"
                      cx="50%"
                      cy="50%"
                      outerRadius="80%"
                    >
                      {data.os_families.map((_, i) => (
                        <Cell key={`os-${i}`} fill={dv.series[i % dv.series.length]} stroke={dv.pieStroke} strokeWidth={2} />
                      ))}
                    </Pie>
                    <ChartTooltip {...tooltipStyle} formatter={(value, name) => [`${value} devices`, name]} />
                  </PieChart>
                </ResponsiveContainer>
              </Box>
              <Box
                sx={{
                  flex: '0 0 auto',
                  width: { xs: '100%', sm: 'auto' },
                  minWidth: { sm: 180 },
                  maxWidth: { sm: '45%' },
                  maxHeight: '100%',
                  overflowY: 'auto',
                }}
              >
                <PieLegend
                  label="OS families"
                  items={data.os_families.map((o) => ({ label: o.os_family, count: o.count }))}
                  colors={dv.series}
                  unit="devices"
                />
              </Box>
            </Box>
          )}
        </Paper>
      </Stack>
    </Box>
  );
};

// ---------------------------------------------------------------------------
// Switches section
// ---------------------------------------------------------------------------

const SwitchesSection: React.FC = () => {
  const { data, loading, error } = usePolling<StatsSwitches>(
    () => statsApi.switches(),
    { interval: 30000, enabled: true },
  );
  const { can } = usePermissions();

  if (loading && !data) {
    return (
      <Box
        sx={{
          display: "flex",
          justifyContent: "center",
          py: 4
        }}><CircularProgress /></Box>
    );
  }
  if (error) {
    return <EmptyState variant="error" title="Couldn't load switch stats" description={error.message} />;
  }
  if (!data) return null;

  return (
    <Box>
      <Typography variant="h5" sx={{
        mb: 2
      }}>Switches</Typography>
      <Paper variant="outlined">
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell sx={{ fontWeight: 600 }}>Name</TableCell>
              <TableCell sx={{ fontWeight: 600 }}>Status</TableCell>
              <TableCell sx={{ fontWeight: 600 }}>Devices</TableCell>
              <TableCell sx={{ fontWeight: 600 }}>Neighbors</TableCell>
              <TableCell sx={{ fontWeight: 600 }}>Last scan</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {data.switches.length === 0 ? (
              <TableRow>
                <TableCell colSpan={5}>
                  <EmptyState
                    compact
                    drawing="switch"
                    title="No switches configured"
                    description={
                      can('switches:write')
                        ? 'Add a switch to start scanning your network.'
                        : 'Ask an administrator to add a switch.'
                    }
                    action={
                      can('switches:write')
                        ? { label: 'Go to Switches', href: '#/switches' }
                        : undefined
                    }
                  />
                </TableCell>
              </TableRow>
            ) : (
              data.switches.map((s) => (
                <TableRow key={s.id}>
                  <TableCell sx={{ maxWidth: 200, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    <Tooltip title={s.name} placement="top" enterDelay={400}>
                      <span>{s.name}</span>
                    </Tooltip>
                  </TableCell>
                  <TableCell>
                    <Chip
                      size="small"
                      label={s.is_active ? 'Active' : 'Inactive'}
                      color={s.is_active ? 'success' : 'default'}
                    />
                  </TableCell>
                  <TableCell>{s.device_count}</TableCell>
                  <TableCell>{s.neighbor_count}</TableCell>
                  <TableCell>
                    {s.last_scan
                      ? formatDistanceToNow(new Date(s.last_scan), { addSuffix: true })
                      : <Typography variant="caption" sx={{
                      color: "text.secondary"
                    }}>never</Typography>}
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </Paper>
    </Box>
  );
};

// ---------------------------------------------------------------------------
// Alerts section
// ---------------------------------------------------------------------------

const formatMttr = (seconds: number | null): string => {
  if (seconds == null) return 'No acked alerts in window';
  if (seconds < 60) return `${seconds.toFixed(0)}s`;
  if (seconds < 3600) return `${(seconds / 60).toFixed(1)}m`;
  if (seconds < 86400) return `${(seconds / 3600).toFixed(1)}h`;
  return `${(seconds / 86400).toFixed(1)}d`;
};

const AlertsSection: React.FC = () => {
  const { data, loading, error } = usePolling<StatsAlerts>(
    () => statsApi.alerts(14),
    { interval: 30000, enabled: true },
  );
  const tooltipStyle = useChartTooltipStyle();
  const dv = useDataviz();

  if (loading && !data) {
    return (
      <Box
        sx={{
          display: "flex",
          justifyContent: "center",
          py: 4
        }}><CircularProgress /></Box>
    );
  }
  if (error) {
    return <EmptyState variant="error" title="Couldn't load alert stats" description={error.message} />;
  }
  if (!data) return null;

  const totalAlerts = data.alerts_by_day.reduce((s, r) => s + r.count, 0);

  return (
    <Box>
      <Typography variant="h5" sx={{
        mb: 2
      }}>Alerts</Typography>
      <Stack
        direction="row"
        spacing={3}
        sx={{
          mb: 3,
          flexWrap: "wrap"
        }}>
        <Box sx={{ flex: 1, minWidth: 160 }}>
          <StatCard title="Alerts last 14 days" value={totalAlerts} />
        </Box>
        <Box sx={{ flex: 1, minWidth: 160 }}>
          <StatCard title="MTTR (mean time to ack)" value={formatMttr(data.mttr_seconds)} />
        </Box>
      </Stack>
      <Paper sx={{ p: 2, mb: 3, height: 400 }}>
        <Typography variant="h6" sx={{
          mb: 1
        }}>Volume per day</Typography>
        <ResponsiveContainer width="100%" height="90%">
          <BarChart data={data.alerts_by_day}>
            <CartesianGrid {...dv.grid} />
            <XAxis dataKey="date" angle={-30} textAnchor="end" height={60} {...dv.axis} />
            <YAxis {...dv.axis} />
            <ChartTooltip {...tooltipStyle} />
            <Bar dataKey="count" fill={dv.primary} name="Alerts" />
          </BarChart>
        </ResponsiveContainer>
      </Paper>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={3}>
        <Paper sx={{ p: 2, flex: 1, height: 'clamp(380px, 55vh, 680px)' }}>
          <Typography variant="h6" sx={{
            mb: 1
          }}>By severity</Typography>
          {data.by_severity.length === 0 ? (
            <EmptyState
              compact
              drawing="alerts"
              title="No alerts yet"
              description="No alerts in the last 14 days."
            />
          ) : (
            <ResponsiveContainer width="100%" height="85%">
              <BarChart data={data.by_severity}>
                <CartesianGrid {...dv.grid} />
                <XAxis dataKey="severity" {...dv.axis} />
                <YAxis {...dv.axis} />
                <ChartTooltip {...tooltipStyle} />
                <Bar dataKey="count" name="Count">
                  {data.by_severity.map((d, i) => (
                    <Cell
                      key={`sev-${i}`}
                      fill={severityColor(dv, d.severity)}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          )}
        </Paper>
        <Paper sx={{ p: 2, flex: 1, height: 'clamp(380px, 55vh, 680px)' }}>
          <Typography variant="h6" sx={{
            mb: 1
          }}>Top alert types</Typography>
          {data.by_type.length === 0 ? (
            <EmptyState
              compact
              drawing="alerts"
              title="No alerts yet"
              description="No alerts in the last 14 days."
            />
          ) : (
            <ResponsiveContainer width="100%" height="85%">
              <BarChart
                data={data.by_type}
                layout="vertical"
                margin={{ left: 90 }}
              >
                <CartesianGrid {...dv.grid} vertical horizontal={false} />
                <XAxis type="number" {...dv.axis} />
                <YAxis dataKey="alert_type" type="category" width={120} {...dv.axis} />
                <ChartTooltip {...tooltipStyle} />
                <Bar dataKey="count" fill={dv.primary} name="Count" />
              </BarChart>
            </ResponsiveContainer>
          )}
        </Paper>
      </Stack>
    </Box>
  );
};

// ---------------------------------------------------------------------------
// Page
// ---------------------------------------------------------------------------

export const Statistics: React.FC = () => (
  <Box>
    <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, mb: 1 }}>
      <Typography variant="h4" component="h1">
        Statistics
      </Typography>
      <FeatureHint hint="statistics" />
    </Box>
    <Typography
      variant="body2"
      sx={{
        color: "text.secondary",
        mb: 3
      }}>
      Read-only network metrics from the last 14 days. Polled every 30s.
      Numbers come from the live database; no separate metrics store.
    </Typography>

    <Box sx={{
      mb: 5
    }}><InventorySection /></Box>
    <Box sx={{
      mb: 5
    }}><SwitchesSection /></Box>
    <Box sx={{
      mb: 5
    }}><AlertsSection /></Box>
  </Box>
);
