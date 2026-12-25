// Dashboard Page with Statistics and Charts.
//
// Widget visibility is per-user via `useDashboardLayout`. The
// Customize button opens a Drawer that toggles widgets on/off and
// persists to `user_dashboard_layouts` via PUT /me/dashboard-layout.
// Widget order is persisted server-side under the "dashboard_layout"
// user preference. It used to live in localStorage under
// netmapper.dashboard_order (the hook migrates it seamlessly).

import React, { useCallback, useEffect, useRef, useState, useMemo } from 'react';
import {
  Box,
  Button,
  Checkbox,
  CircularProgress,
  Divider,
  Drawer,
  FormControlLabel,
  IconButton,
  List,
  ListItem,
  Paper,
  Skeleton,
  Stack,
  Tooltip,
  Typography,
  Alert,
  useMediaQuery,
  useTheme,
} from '@mui/material';
import {
  Close as CloseIcon,
  Devices as DevicesIcon,
  CheckCircle as ActiveIcon,
  Cancel as InactiveIcon,
  DragIndicator as DragIcon,
  Router as RouterIcon,
  PlayArrow as ScanIcon,
  Tune as CustomizeIcon,
  RestartAlt as ResetIcon,
  // The "?" next to the title is the feature hint; the help panel and tour
  // button uses a book icon so the two do not look the same.
  MenuBookOutlined as HelpIcon,
} from '@mui/icons-material';
import { ContextHelpDrawer } from '../components/ContextHelpDrawer';
import { FeatureHint } from '../components/FeatureHint';
import { DeviceMixCard } from '../components/DeviceMixCard';
import { PageTour } from '../components/PageTour';
import { getTourForPage, isTourSeen } from '../hooks/usePageTours';
import { usePermissions } from '../hooks/usePermissions';
import { usePreference } from '../hooks/usePreference';
import { useChartTooltipStyle } from '../hooks/useChartTooltipStyle';
import { useDataviz } from '../theme/dataviz';
import { BarChart, Bar, PieChart, Pie, Cell, XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, Legend, ResponsiveContainer } from 'recharts';
import { StatCard } from '../components/StatCard';
import { SetupStatusWidget } from '../components/SetupStatusWidget';
import { NewSinceCard } from '../components/NewSinceCard';
import { EmptyState } from '../components/EmptyState';
import { deviceApi, auditLogApi } from '../services/api';
import { usePolling } from '../hooks/usePolling';
import { useDashboardLayout, type DashboardWidgetDef } from '../hooks/useDashboardLayout';
import type { DashboardStats, AuditLogRow } from '../types';
import { RelativeDate } from '../components/RelativeDate';
import { ChartSummary } from '../components/ChartSummary';
import { PieLegend } from '../components/PieLegend';
import { PrintButton } from '../components/print/PrintButton';
import { Assignment as ReportIcon } from '@mui/icons-material';

// The canonical list of Dashboard widgets, in render order.
// Widget IDs are stable across releases - renaming an id orphans saved
// layouts. Add new widgets to the end of this list.
const DASHBOARD_WIDGETS: DashboardWidgetDef[] = [
  { id: 'stat-cards',        label: 'Stat cards',         description: 'Total / active / inactive device counts and switch totals' },
  { id: 'last-scan',         label: 'Last scan banner',   description: 'When the most recent scan completed' },
  { id: 'device-mix',        label: 'Device mix',         description: 'OS family chip row, click-through to filtered Devices' },
  { id: 'top-vendors',       label: 'Top Vendors chart',  description: 'Bar chart of device manufacturer distribution' },
  { id: 'os-families',       label: 'OS Families pie',    description: 'Classifier-derived OS breakdown (Windows / macOS / Linux / ...)' },
  { id: 'devices-per-vlan',  label: 'Devices per VLAN',   description: 'Pie chart of top 10 VLANs + "Other" rollup' },
  { id: 'activity',          label: 'Activity feed',      description: 'Recent audit log entries (admin only)' },
];

// Devices-per-VLAN can have 100+ entries on a real network; rendering each
// as a pie slice + legend item turns the card into noise. Show the top N
// by count and roll the rest into a single "Other" slice so the legend
// stays scannable.
const VLAN_TOP_N = 10;
const aggregateVlanData = (
  data: { vlan: string; count: number }[],
): { vlan: string; count: number }[] => {
  if (data.length <= VLAN_TOP_N) return data;
  const top = data.slice(0, VLAN_TOP_N);
  const rest = data.slice(VLAN_TOP_N);
  const otherCount = rest.reduce((sum, d) => sum + d.count, 0);
  return [...top, { vlan: `Other (${rest.length} VLANs)`, count: otherCount }];
};

// Widgets that span the full dashboard width; the rest share two columns on large screens.
const FULL_WIDTH_WIDGETS: ReadonlySet<string> = new Set(['stat-cards', 'last-scan', 'device-mix', 'activity']);

const VENDOR_LABEL_MAX = 16;

/** Rotated x-axis tick that truncates long vendor names; full name in a title tooltip. */
const VendorTick: React.FC<{ x?: number; y?: number; payload?: { value: string } }> = ({ x = 0, y = 0, payload }) => {
  const full = String(payload?.value ?? '');
  const text = full.length > VENDOR_LABEL_MAX ? `${full.slice(0, VENDOR_LABEL_MAX - 1)}...` : full;
  return (
    <g transform={`translate(${x},${y})`}>
      <text dy={8} textAnchor="end" fill="currentColor" fontSize={12} transform="rotate(-45)">
        <title>{full}</title>
        {text}
      </text>
    </g>
  );
};

const DEFAULT_ORDER = DASHBOARD_WIDGETS.map((w) => w.id);

// Draggable shell for a dashboard widget.
interface DashboardWidgetShellProps {
  /** Span both grid columns on large screens. */
  wide?: boolean;
  id: string;
  dragId: string | null;
  dragOverId: string | null;
  onDragStart: (id: string) => void;
  onDragOver: (id: string) => void;
  onDrop: (id: string) => void;
  onDragEnd: () => void;
  children: React.ReactNode;
}

const DashboardWidgetShell: React.FC<DashboardWidgetShellProps> = ({
  id,
  dragId,
  dragOverId,
  onDragStart,
  onDragOver,
  onDrop,
  onDragEnd,
  wide,
  children,
}) => {
  const isDragging = dragId === id;
  const isDragTarget = dragOverId === id;
  return (
    <Box
      draggable
      data-widget-id={id}
      onDragStart={() => onDragStart(id)}
      onDragOver={(e) => { e.preventDefault(); onDragOver(id); }}
      onDrop={(e) => { e.preventDefault(); onDrop(id); }}
      onDragEnd={onDragEnd}
      sx={{
        opacity: isDragging ? 0.4 : 1,
        outline: isDragTarget ? '2px dashed' : 'none',
        outlineColor: isDragTarget ? 'primary.main' : undefined,
        borderRadius: 1,
        cursor: 'grab',
        position: 'relative',
        minWidth: 0,
        // Wide widgets span both columns of the dashboard grid on large screens.
        gridColumn: wide ? { lg: '1 / -1' } : undefined,
        '&:active': { cursor: 'grabbing' },
      }}
    >
      <Box
        sx={{
          position: 'absolute',
          top: 6,
          right: 6,
          zIndex: 10,
          opacity: 0.3,
          pointerEvents: 'none',
        }}
        data-no-print="true"
      >
        <DragIcon fontSize="small" />
      </Box>
      {children}
    </Box>
  );
};

interface DashboardProps {
  /** Whether a scan is currently in-flight (controls button disabled state). */
  scanning: boolean;
  /** Start a network scan. Provided by App.tsx from the global useStartScan instance. */
  handleScan: () => Promise<void>;
  /** User role. The activity feed is admin-only. */
  userRole?: string;
  /** Navigate callback for activity feed entries. */
  onNavigate?: (page: string) => void;
  /**
   * True while a blocking onboarding dialog (Welcome modal, first-run wizard)
   * is open. The auto-start tour waits until this becomes false.
   */
  tourBlocked?: boolean;
}

export const Dashboard: React.FC<DashboardProps> = ({ scanning, handleScan, userRole, onNavigate, tourBlocked = false }) => {
  const { data: stats, loading, error } = usePolling<DashboardStats>(
    deviceApi.getStats,
    { interval: 10000, enabled: true }
  );
  const tooltipStyle = useChartTooltipStyle();
  // Start Scan shows only with scan:trigger; the API checks on its own.
  const { can } = usePermissions();
  const canScan = can('scan:trigger');
  const dv = useDataviz();
  // Phone width (below sm): KPI tiles in two columns, charts as short lists.
  const theme = useTheme();
  const isPhone = useMediaQuery(theme.breakpoints.down('sm'));

  // Activity feed - poll recent audit log entries (admin-only).
  // interval=0 means fetch once; no aggressive auto-refresh for an audit feed.
  const isAdmin = userRole === 'admin';
  const { data: activityRows } = usePolling<AuditLogRow[]>(
    auditLogApi.recent,
    { interval: 30000, enabled: isAdmin }
  );

  // Per-user widget visibility. Loaded once from
  // /me/dashboard-layout; defaults to every widget visible when the user
  // hasn't customised. The Customize drawer is hidden by default.
  const { visible, setVisible, reset } = useDashboardLayout(DASHBOARD_WIDGETS);
  const [customizeOpen, setCustomizeOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);

  // Drag/drop widget order, persisted server-side.
  // usePreference handles the seamless migration from the legacy
  // netmapper.dashboard_order localStorage key.
  const {
    value: rawWidgetOrder,
    setValue: setWidgetOrderPref,
  } = usePreference<string[]>('dashboard_layout', DEFAULT_ORDER);

  // Merge saved order with the canonical DEFAULT_ORDER: keep saved positions
  // for known ids and append any new widget ids at the end.
  const widgetOrder = useMemo(() => {
    const saved = Array.isArray(rawWidgetOrder) ? rawWidgetOrder : DEFAULT_ORDER;
    const knownSet = new Set(DEFAULT_ORDER);
    const filtered = saved.filter((id) => knownSet.has(id));
    const inSaved = new Set(filtered);
    const appended = DEFAULT_ORDER.filter((id) => !inSaved.has(id));
    return [...filtered, ...appended];
  }, [rawWidgetOrder]);

  const [dragId, setDragId] = useState<string | null>(null);
  const [dragOverId, setDragOverId] = useState<string | null>(null);
  const dragIdRef = useRef<string | null>(null);

  const handleDragStart = useCallback((id: string) => {
    setDragId(id);
    dragIdRef.current = id;
  }, []);

  const handleDragOver = useCallback((id: string) => {
    if (dragIdRef.current && dragIdRef.current !== id) {
      setDragOverId(id);
    }
  }, []);

  const handleDrop = useCallback((targetId: string) => {
    const sourceId = dragIdRef.current;
    if (!sourceId || sourceId === targetId) return;
    const next = [...widgetOrder];
    const from = next.indexOf(sourceId);
    const to = next.indexOf(targetId);
    if (from === -1 || to === -1) return;
    next.splice(from, 1);
    next.splice(to, 0, sourceId);
    void setWidgetOrderPref(next);
  }, [widgetOrder, setWidgetOrderPref]);

  const handleDragEnd = useCallback(() => {
    setDragId(null);
    setDragOverId(null);
    dragIdRef.current = null;
  }, []);

  const handleResetLayout = useCallback(async () => {
    await setWidgetOrderPref(DEFAULT_ORDER);
    await reset();
  }, [reset, setWidgetOrderPref]);
  const [tourActive, setTourActive] = useState(false);
  const dashboardTourSteps = getTourForPage('dashboard', can) ?? [];

  // Auto-fire the tour on first visit (tour not yet seen).
  // Waits while an onboarding dialog (Welcome modal) is open.
  useEffect(() => {
    if (tourBlocked) return;
    if (dashboardTourSteps.length > 0 && !isTourSeen('dashboard')) {
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setTourActive(true);
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tourBlocked]);

  if (loading && !stats) {
    return (
      <Box>
        <Box
          sx={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            mb: 3
          }}>
          <Skeleton variant="text" width={180} height={48} />
          <Box
            sx={{
              display: "flex",
              gap: 1
            }}>
            <Skeleton variant="rectangular" width={110} height={36} sx={{ borderRadius: 1 }} />
            <Skeleton variant="rectangular" width={110} height={36} sx={{ borderRadius: 1 }} />
          </Box>
        </Box>
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={3} sx={{
          mb: 3
        }}>
          {[0, 1, 2, 3].map((i) => (
            <Box key={i} sx={{ flex: 1 }}>
              <Skeleton variant="rectangular" height={120} sx={{ borderRadius: 1 }} />
            </Box>
          ))}
        </Stack>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={3}>
          {[0, 1, 2].map((i) => (
            <Box key={i} sx={{ flex: 1 }}>
              <Skeleton variant="rectangular" height={400} sx={{ borderRadius: 1 }} />
            </Box>
          ))}
        </Stack>
      </Box>
    );
  }

  if (error) {
    return (
      <Alert severity="error">
        Failed to load dashboard data: {error.message}
      </Alert>
    );
  }

  if (!stats) {
    return <Alert severity="warning">No data available</Alert>;
  }

  return (
    <Box>
      {/* Setup status card - hides itself when all steps are complete */}
      <SetupStatusWidget />
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          mb: 3,
          flexWrap: "wrap",
          gap: 2
        }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
          <Typography variant="h4" component="h1">
            Dashboard
          </Typography>
          <FeatureHint hint="dashboard" />
        </Box>
        <Box
          data-no-print="true"
          sx={(t) => ({
            display: "flex",
            gap: 1,
            alignItems: "center",
            // Phones: the buttons wrap, each with a 44 px target.
            flexWrap: "wrap",
            [t.breakpoints.down('sm')]: {
              '& .MuiButton-root, & .MuiIconButton-root': { minHeight: 44, minWidth: 44 },
            },
          })}>
          <Tooltip title="Page help and tour">
            <IconButton
              onClick={() => setHelpOpen(true)}
              aria-label="Open Dashboard help"
              data-tour="dashboard-help-btn"
              size="small"
            >
              <HelpIcon />
            </IconButton>
          </Tooltip>
          <Tooltip title="Reset widget order and visibility to default" describeChild>
            <Button
              variant="outlined"
              size="small"
              startIcon={<ResetIcon />}
              onClick={handleResetLayout}
            >
              Reset layout
            </Button>
          </Tooltip>
          <Tooltip title="Customize which widgets appear on your Dashboard">
            <Button
              variant="outlined"
              startIcon={<CustomizeIcon />}
              onClick={() => setCustomizeOpen(true)}
              data-tour="dashboard-customize"
            >
              Customize
            </Button>
          </Tooltip>
          {canScan && (
            <Tooltip title="Manually trigger a scan of all active switches">
              <span data-tour="dashboard-start-scan">
                <Button
                  variant="contained"
                  color="primary"
                  startIcon={scanning ? <CircularProgress size={20} color="inherit" /> : <ScanIcon />}
                  onClick={handleScan}
                  disabled={scanning}
                >
                  {scanning ? 'Scanning...' : 'Start Scan'}
                </Button>
              </span>
            </Tooltip>
          )}
          <PrintButton title="Print the Dashboard or save it as a PDF" />
          {onNavigate && (
            <Tooltip
              title="One page for an audit or a change window: counts, switches, last scan and open alerts"
              describeChild
            >
              <Button
                variant="outlined"
                startIcon={<ReportIcon />}
                onClick={() => onNavigate('inventory-report')}
              >
                Inventory report
              </Button>
            </Tooltip>
          )}
        </Box>
      </Box>
      {/* "New since your last visit" - hidden on the first visit */}
      <NewSinceCard />
      {/* Widgets rendered in drag/drop order */}
      <Box
        sx={{
          display: 'grid',
          gap: 2,
          gridTemplateColumns: { xs: 'minmax(0, 1fr)', lg: 'repeat(2, minmax(0, 1fr))' },
        }}
      >
        {widgetOrder.map((widgetId) => {
          if (!visible.has(widgetId)) return null;

          let content: React.ReactNode = null;

          if (widgetId === 'stat-cards') {
            content = (
              // Four tiles in a row from sm up, two columns on a phone.
              <Box
                data-tour="dashboard-stat-cards"
                data-testid="dashboard-kpi-grid"
                sx={{
                  display: 'grid',
                  gap: { xs: 1.5, sm: 3 },
                  gridTemplateColumns: { xs: 'repeat(2, minmax(0, 1fr))', sm: 'repeat(4, minmax(0, 1fr))' },
                }}
              >
                <Box sx={{ flex: 1 }}>
                  <StatCard title="Total Devices" value={stats.totalDevices} icon={<DevicesIcon />} color="primary.main" />
                </Box>
                <Box sx={{ flex: 1 }}>
                  <StatCard title="Active Devices" value={stats.activeDevices} icon={<ActiveIcon />} color="success.main" />
                </Box>
                <Box sx={{ flex: 1 }}>
                  <StatCard title="Inactive Devices" value={stats.inactiveDevices} icon={<InactiveIcon />} color="error.main" />
                </Box>
                <Box sx={{ flex: 1 }}>
                  <StatCard title="Switches" value={`${stats.activeSwitches}/${stats.totalSwitches}`} subtitle="Active / Total" icon={<RouterIcon />} color="primary.main" />
                </Box>
              </Box>
            );
          }

          if (widgetId === 'last-scan' && stats.lastScanTime) {
            content = (
              <Alert severity="info" data-tour="dashboard-last-scan">
                Last scan: <RelativeDate value={stats.lastScanTime} />
              </Alert>
            );
          }

          if (widgetId === 'device-mix') {
            // Aggregate OS-family chip row with click-through
            // to the Devices page. Complements the existing OS Families pie
            // (that widget shows the shape; this one is the workflow shortcut).
            content = <DeviceMixCard onNavigate={onNavigate ? (page, params) => {
              if (params?.os_family) {
                window.location.hash = `#/devices?os_family=${encodeURIComponent(params.os_family)}`;
              }
              onNavigate(page);
            } : undefined} />;
          }

          if (widgetId === 'top-vendors') {
            content = (
              <Paper sx={{ p: 2, height: isPhone ? 'auto' : 'clamp(380px, 55vh, 720px)' }} data-tour="dashboard-vendor-chart">
                <Typography variant="h6" gutterBottom>Top Vendors</Typography>
                {isPhone && stats.topVendors.length > 0 ? (
                  <ChartSummary
                    label="Top vendors by device count"
                    items={stats.topVendors.map((v) => ({ label: v.vendor, count: v.count }))}
                  />
                ) : stats.topVendors.length > 0 ? (
                  <Box role="img" aria-label={`Bar chart: top vendors by device count. Leading vendor: ${stats.topVendors[0]?.vendor ?? 'none'}`} sx={{ height: '90%' }}>
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={stats.topVendors}>
                        <CartesianGrid {...dv.grid} />
                        <XAxis
                          {...dv.axis}
                          dataKey="vendor"
                          angle={-45}
                          textAnchor="end"
                          height={110}
                          interval={0}
                          tickMargin={4}
                          tick={<VendorTick />}
                        />
                        <YAxis {...dv.axis} />
                        <ChartTooltip {...tooltipStyle} />
                        <Legend verticalAlign="top" height={32} {...dv.legend} />
                        <Bar dataKey="count" fill={dv.primary} name="Device Count" />
                      </BarChart>
                    </ResponsiveContainer>
                  </Box>
                ) : (
                  <Box
                    sx={{
                      display: "flex",
                      justifyContent: "center",
                      alignItems: "center",
                      height: "90%"
                    }}>
                    <EmptyState
                      compact
                      drawing="chart"
                      title="No vendor data yet"
                      description={
                        canScan
                          ? 'Run a scan to see which vendors are on your network.'
                          : 'It appears after the next scan.'
                      }
                    />
                  </Box>
                )}
              </Paper>
            );
          }

          if (widgetId === 'os-families') {
            content = (
              <Paper sx={{ p: 2, height: isPhone ? 'auto' : 'clamp(380px, 55vh, 720px)' }}>
                <Typography variant="h6" gutterBottom>OS Families</Typography>
                {isPhone && stats.osFamilies.length > 0 ? (
                  <ChartSummary
                    label="OS families by device count"
                    items={stats.osFamilies.map((o) => ({ label: o.os_family, count: o.count }))}
                  />
                ) : stats.osFamilies.length > 0 ? (
                  <Box
                    data-testid="os-families-chart"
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
                            data={stats.osFamilies}
                            dataKey="count"
                            nameKey="os_family"
                            cx="50%"
                            cy="50%"
                            outerRadius="80%"
                          >
                            {stats.osFamilies.map((_, index) => (
                              <Cell key={`os-cell-${index}`} fill={dv.series[index % dv.series.length]} stroke={dv.pieStroke} strokeWidth={2} />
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
                        items={stats.osFamilies.map((o) => ({ label: o.os_family, count: o.count }))}
                        colors={dv.series}
                        unit="devices"
                      />
                    </Box>
                  </Box>
                ) : (
                  <Box
                    sx={{
                      display: "flex",
                      justifyContent: "center",
                      alignItems: "center",
                      height: "90%"
                    }}>
                    <EmptyState
                      compact
                      drawing="chart"
                      title="No OS data yet"
                      description={
                        canScan
                          ? 'Run a scan to populate device classification.'
                          : 'It appears after the next scan.'
                      }
                    />
                  </Box>
                )}
              </Paper>
            );
          }

          if (widgetId === 'devices-per-vlan') {
            const vlanData = aggregateVlanData(stats.devicesPerVlan);
            content = (
              <Paper sx={{ p: 2, height: isPhone ? 'auto' : 'clamp(380px, 55vh, 720px)' }}>
                <Typography variant="h6" gutterBottom>Devices per VLAN</Typography>
                {isPhone && stats.devicesPerVlan.length > 0 ? (
                  <ChartSummary
                    label="Devices per VLAN"
                    items={stats.devicesPerVlan.map((v) => ({ label: `VLAN ${v.vlan}`, count: v.count }))}
                  />
                ) : stats.devicesPerVlan.length > 0 ? (
                  <Box role="img" aria-label="Pie chart: devices per VLAN distribution" sx={{ height: '90%' }}>
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie data={vlanData} dataKey="count" nameKey="vlan" cx="50%" cy="45%" outerRadius={110}>
                          {vlanData.map((_, index) => (
                            <Cell key={`cell-${index}`} fill={dv.series[index % dv.series.length]} stroke={dv.pieStroke} strokeWidth={2} />
                          ))}
                        </Pie>
                        <ChartTooltip {...tooltipStyle} formatter={(value, name) => [`${value} devices`, String(name).startsWith('Other') ? name : `VLAN ${name}`]} />
                        <Legend verticalAlign="bottom" layout="horizontal" wrapperStyle={{ ...dv.legend.wrapperStyle, paddingTop: 8 }} formatter={(value) => String(value).startsWith('Other') ? value : `VLAN ${value}`} />
                      </PieChart>
                    </ResponsiveContainer>
                  </Box>
                ) : (
                  <Box
                    sx={{
                      display: "flex",
                      justifyContent: "center",
                      alignItems: "center",
                      height: "90%"
                    }}>
                    <EmptyState
                      compact
                      drawing="chart"
                      title="No VLAN data yet"
                      description={
                        canScan
                          ? 'Run a scan to count the devices on each VLAN.'
                          : 'It appears after the next scan.'
                      }
                    />
                  </Box>
                )}
              </Paper>
            );
          }

          if (widgetId === 'activity' && isAdmin) {
            content = (
              <Paper sx={{ p: 2 }}>
                <Box
                  sx={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    mb: 1
                  }}>
                  <Typography variant="h6">Recent Activity</Typography>
                  {onNavigate && (
                    <Button size="small" variant="text" onClick={() => onNavigate('admin')}>
                      View full audit log
                    </Button>
                  )}
                </Box>
                {activityRows && activityRows.length > 0 ? (
                  <List dense disablePadding>
                    {activityRows.map((row) => (
                      <ListItem
                        key={row.id}
                        disablePadding
                        sx={{
                          cursor: onNavigate ? 'pointer' : 'default',
                          borderRadius: 1,
                          '&:hover': onNavigate ? { bgcolor: 'action.hover' } : undefined,
                        }}
                        onClick={() => onNavigate?.('admin')}
                      >
                        <Box sx={{ py: 0.5, px: 1, width: '100%' }}>
                          <Box
                            sx={{
                              display: "flex",
                              justifyContent: "space-between",
                              alignItems: "baseline"
                            }}>
                            <Typography variant="body2" component="span">
                              <Typography component="span" variant="body2" sx={{
                                fontWeight: 600
                              }}>
                                {row.actor_username ?? 'system'}
                              </Typography>
                              {' '}
                              <Typography component="span" variant="body2" sx={{
                                color: "text.secondary"
                              }}>
                                {row.action}
                              </Typography>
                              {row.target_type && (
                                <>
                                  {' '}
                                  <Typography component="span" variant="body2" sx={{
                                    color: "text.secondary"
                                  }}>
                                    {row.target_type}
                                    {row.target_id ? ` #${row.target_id}` : ''}
                                  </Typography>
                                </>
                              )}
                            </Typography>
                            <Typography
                              variant="caption"
                              sx={{
                                color: "text.secondary",
                                ml: 1,
                                flexShrink: 0
                              }}>
                              <RelativeDate value={row.occurred_at} />
                            </Typography>
                          </Box>
                        </Box>
                      </ListItem>
                    ))}
                  </List>
                ) : (
                  <EmptyState compact title="No recent activity" description="Admin actions will appear here." />
                )}
              </Paper>
            );
          }

          if (!content) return null;
          return (
            <DashboardWidgetShell
              key={widgetId}
              id={widgetId}
              wide={FULL_WIDTH_WIDGETS.has(widgetId)}
              dragId={dragId}
              dragOverId={dragOverId}
              onDragStart={handleDragStart}
              onDragOver={handleDragOver}
              onDrop={handleDrop}
              onDragEnd={handleDragEnd}
            >
              {content}
            </DashboardWidgetShell>
          );
        })}
      </Box>
      {/* Customize drawer - toggle widget visibility per user. */}
      <Drawer
        anchor="right"
        open={customizeOpen}
        onClose={() => setCustomizeOpen(false)}
      >
        <Box sx={{ width: 340, p: 2 }} role="presentation">
          <Box
            sx={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              mb: 1
            }}>
            <Typography variant="h6">Customize Dashboard</Typography>
            <IconButton onClick={() => setCustomizeOpen(false)} aria-label="Close">
              <CloseIcon />
            </IconButton>
          </Box>
          <Typography
            variant="body2"
            sx={{
              color: "text.secondary",
              mb: 2
            }}>
            Toggle which widgets appear on your Dashboard. Changes save
            automatically.
          </Typography>
          <Divider />
          <List>
            {DASHBOARD_WIDGETS.map((w) => (
              <ListItem key={w.id} disablePadding sx={{ display: 'block', py: 0.5 }}>
                <FormControlLabel
                  control={
                    <Checkbox
                      checked={visible.has(w.id)}
                      onChange={async (e) => {
                        const next = new Set(visible);
                        if (e.target.checked) next.add(w.id);
                        else next.delete(w.id);
                        // Preserve canonical order from DASHBOARD_WIDGETS.
                        const ordered = DASHBOARD_WIDGETS
                          .map((d) => d.id)
                          .filter((id) => next.has(id));
                        await setVisible(ordered);
                      }}
                    />
                  }
                  label={
                    <Box>
                      <Typography variant="body2">{w.label}</Typography>
                      {w.description && (
                        <Typography variant="caption" sx={{
                          color: "text.secondary"
                        }}>
                          {w.description}
                        </Typography>
                      )}
                    </Box>
                  }
                />
              </ListItem>
            ))}
          </List>
          <Divider sx={{ my: 2 }} />
          <Tooltip title="Restore the default Dashboard - show every widget in default order.">
            <Button
              variant="outlined"
              startIcon={<ResetIcon />}
              onClick={handleResetLayout}
              fullWidth
            >
              Reset to default
            </Button>
          </Tooltip>
        </Box>
      </Drawer>
      {/* Context help drawer */}
      <ContextHelpDrawer
        open={helpOpen}
        page="dashboard"
        onClose={() => setHelpOpen(false)}
        onStartTour={() => setTourActive(true)}
        hasTour={dashboardTourSteps.length > 0}
      />
      {/* Page tour - only shown when tourActive=true and tour not yet seen
          (or when re-triggered from the help drawer which resets the flag) */}
      {tourActive && !tourBlocked && dashboardTourSteps.length > 0 && (
        <PageTour
          steps={dashboardTourSteps}
          pageKey="dashboard"
          onClose={() => setTourActive(false)}
        />
      )}
    </Box>
  );
};
