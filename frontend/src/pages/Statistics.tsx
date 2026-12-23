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
  useTheme,
} from '@mui/material';
import { EmptyState } from '../components/EmptyState';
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
import type {
  StatsInventory,
  StatsSwitches,
  StatsAlerts,
} from '../types';

const COLORS = [
  '#0088FE', '#00C49F', '#FFBB28', '#FF8042', '#8884D8',
  '#82CA9D', '#FFC658', '#FF6B9D', '#C084FC', '#FB923C',
];

const SEVERITY_COLOR: Record<string, string> = {
  info: '#0288d1',
  warning: '#ed6c02',
  critical: '#d32f2f',
  error: '#d32f2f',
};

// Recharts colours each tooltip row in its series colour. On the tooltip's
// white panel those colours fail the 4.5:1 text contrast (axe), and the
// white panel ignores dark mode. Rows use the theme's text colour on the
// paper colour instead; the legend still shows each series colour.
function useChartTooltipStyle() {
  const theme = useTheme();
  const text = { color: theme.palette.text.primary };
  return {
    contentStyle: {
      ...text,
      backgroundColor: theme.palette.background.paper,
      borderColor: theme.palette.divider,
    },
    itemStyle: text,
    labelStyle: text,
  };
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
        <Paper sx={{ p: 2, flex: 1, minWidth: 160 }}>
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>Total devices</Typography>
          <Typography variant="h4">{data.summary.total}</Typography>
        </Paper>
        <Paper sx={{ p: 2, flex: 1, minWidth: 160 }}>
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>Active</Typography>
          <Typography variant="h4" sx={{
            color: "success.main"
          }}>{data.summary.active}</Typography>
        </Paper>
        <Paper sx={{ p: 2, flex: 1, minWidth: 160 }}>
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>Inactive</Typography>
          <Typography variant="h4" sx={{
            color: "error.main"
          }}>{data.summary.inactive}</Typography>
        </Paper>
      </Stack>
      {/* Churn timeline */}
      <Paper sx={{ p: 2, mb: 3, height: 'clamp(380px, 50vh, 600px)' }}>
        <Typography variant="h6" sx={{
          mb: 1
        }}>Churn (last 14 days)</Typography>
        <ResponsiveContainer width="100%" height="90%">
          <LineChart data={data.churn_by_day}>
            <CartesianGrid strokeDasharray="3 3" />
            <XAxis dataKey="date" angle={-30} textAnchor="end" height={60} />
            <YAxis />
            <ChartTooltip {...tooltipStyle} />
            <Legend />
            <Line type="monotone" dataKey="new" stroke="#4caf50" name="New" />
            <Line type="monotone" dataKey="moved" stroke="#ff9800" name="Moved" />
            <Line type="monotone" dataKey="ip_changed" stroke="#2196f3" name="IP changed" />
            <Line type="monotone" dataKey="offline" stroke="#f44336" name="Offline" />
            <Line type="monotone" dataKey="online" stroke="#9c27b0" name="Online" />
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
            <Typography sx={{
              color: "text.secondary"
            }}>No vendor data yet.</Typography>
          ) : (
            <ResponsiveContainer width="100%" height="90%">
              <BarChart data={data.top_vendors.slice(0, 15)}>
                <CartesianGrid strokeDasharray="3 3" />
                <XAxis dataKey="vendor" angle={-45} textAnchor="end" height={110} />
                <YAxis />
                <ChartTooltip {...tooltipStyle} />
                <Bar dataKey="count" fill="#1976d2" name="Device count" />
              </BarChart>
            </ResponsiveContainer>
          )}
        </Paper>
        <Paper sx={{ p: 2, flex: 1, height: 'clamp(420px, 60vh, 780px)' }}>
          <Typography variant="h6" sx={{
            mb: 1
          }}>OS families</Typography>
          {data.os_families.length === 0 ? (
            <Typography align="center" sx={{
              color: "text.secondary"
            }}>
              No OS data yet. Run a scan to populate device classification.
            </Typography>
          ) : (
            <ResponsiveContainer width="100%" height="90%">
              <PieChart>
                <Pie
                  data={data.os_families}
                  dataKey="count"
                  nameKey="os_family"
                  cx="50%"
                  cy="45%"
                  outerRadius={110}
                  label={(props: unknown) => {
                    const { os_family, count } = props as { os_family: string; count: number };
                    return `${os_family}: ${count}`;
                  }}
                >
                  {data.os_families.map((_, i) => (
                    <Cell key={`os-${i}`} fill={COLORS[i % COLORS.length]} />
                  ))}
                </Pie>
                <ChartTooltip {...tooltipStyle} />
                <Legend
                  verticalAlign="bottom"
                  layout="horizontal"
                  wrapperStyle={{ fontSize: '0.75rem' }}
                />
              </PieChart>
            </ResponsiveContainer>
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
                  <Typography sx={{
                    color: "text.secondary"
                  }}>No switches configured.</Typography>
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
        <Paper sx={{ p: 2, flex: 1, minWidth: 160 }}>
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>Alerts last 14 days</Typography>
          <Typography variant="h4">{totalAlerts}</Typography>
        </Paper>
        <Paper sx={{ p: 2, flex: 1, minWidth: 160 }}>
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>MTTR (mean time to ack)</Typography>
          <Typography variant="h4">{formatMttr(data.mttr_seconds)}</Typography>
        </Paper>
      </Stack>
      <Paper sx={{ p: 2, mb: 3, height: 400 }}>
        <Typography variant="h6" sx={{
          mb: 1
        }}>Volume per day</Typography>
        <ResponsiveContainer width="100%" height="90%">
          <BarChart data={data.alerts_by_day}>
            <CartesianGrid strokeDasharray="3 3" />
            <XAxis dataKey="date" angle={-30} textAnchor="end" height={60} />
            <YAxis />
            <ChartTooltip {...tooltipStyle} />
            <Bar dataKey="count" fill="#ed6c02" name="Alerts" />
          </BarChart>
        </ResponsiveContainer>
      </Paper>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={3}>
        <Paper sx={{ p: 2, flex: 1, height: 'clamp(380px, 55vh, 680px)' }}>
          <Typography variant="h6" sx={{
            mb: 1
          }}>By severity</Typography>
          {data.by_severity.length === 0 ? (
            <Typography sx={{
              color: "text.secondary"
            }}>No alerts yet.</Typography>
          ) : (
            <ResponsiveContainer width="100%" height="85%">
              <BarChart data={data.by_severity}>
                <CartesianGrid strokeDasharray="3 3" />
                <XAxis dataKey="severity" />
                <YAxis />
                <ChartTooltip {...tooltipStyle} />
                <Bar dataKey="count" name="Count">
                  {data.by_severity.map((d, i) => (
                    <Cell
                      key={`sev-${i}`}
                      fill={SEVERITY_COLOR[d.severity] || '#9e9e9e'}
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
            <Typography sx={{
              color: "text.secondary"
            }}>No alerts yet.</Typography>
          ) : (
            <ResponsiveContainer width="100%" height="85%">
              <BarChart
                data={data.by_type}
                layout="vertical"
                margin={{ left: 90 }}
              >
                <CartesianGrid strokeDasharray="3 3" />
                <XAxis type="number" />
                <YAxis dataKey="alert_type" type="category" width={120} />
                <ChartTooltip {...tooltipStyle} />
                <Bar dataKey="count" fill="#1976d2" name="Count" />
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
    <Typography variant="h4" component="h1" sx={{
      mb: 1
    }}>
      Statistics
    </Typography>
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
