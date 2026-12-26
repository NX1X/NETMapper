// DeviceTimelineDrawer - change-event history panel for a single device
//
// Opens as a right-side Drawer from the Devices DataGrid "View history" action.
// Performs a one-shot fetch per open; re-fetches only when the event_type filter
// chip changes. No polling (history is append-only and read on demand).
//
// PresenceSparkline sits at the top. It shows per-day observation counts
// over the last 30 days as a binary-presence bar chart (inline SVG, no library).

import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Alert,
  Box,
  Chip,
  Drawer,
  IconButton,
  Skeleton,
  Typography,
} from '@mui/material';
import { Close as CloseIcon } from '@mui/icons-material';
import {
  Timeline,
  TimelineConnector,
  TimelineContent,
  TimelineDot,
  TimelineItem,
  TimelineSeparator,
} from '@mui/lab';
import { formatDistanceToNow } from 'date-fns';
import { deviceApi } from '../services/api';
import { useDataviz } from '../theme/dataviz';
import type { Device, DeviceEventType, DeviceObservation } from '../types';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const DRAWER_WIDTH = 480;
const HISTORY_LIMIT = 200;

type FilterValue = 'all' | DeviceEventType;

const FILTER_CHIPS: { label: string; value: FilterValue }[] = [
  { label: 'All', value: 'all' },
  { label: 'New', value: 'new' },
  { label: 'Moved', value: 'moved' },
  { label: 'IP Changed', value: 'ip_changed' },
  { label: 'Offline', value: 'offline' },
  { label: 'Online', value: 'online' },
];

type DotColor = 'success' | 'warning' | 'info' | 'error' | 'primary';

const EVENT_DOT_COLOR: Record<DeviceEventType, DotColor> = {
  new: 'success',
  moved: 'warning',
  ip_changed: 'info',
  offline: 'error',
  online: 'primary',
};

const EVENT_LABEL: Record<DeviceEventType, string> = {
  new: 'New',
  moved: 'Moved',
  ip_changed: 'IP Changed',
  offline: 'Offline',
  online: 'Online',
};

// ---------------------------------------------------------------------------
// Delta computation
// ---------------------------------------------------------------------------
// The history array is newest-first. To compute "before -> after" we compare
// observation[i] (newer) with observation[i+1] (older, i.e. the "before"
// state). For the oldest entry (last in the array, i = length-1) there is no
// prior row so we render the absolute field values instead of a delta.

function computeSummary(
  obs: DeviceObservation,
  prev: DeviceObservation | null // prev = the older entry (obs[i+1])
): string {
  switch (obs.event_type) {
    case 'new':
      return `first seen on port ${obs.port ?? '-'} (VLAN ${obs.vlan ?? '-'})`;

    case 'moved': {
      const fromPort = prev?.port ?? '-';
      const toPort = obs.port ?? '-';
      return `port: ${fromPort} → ${toPort}`;
    }

    case 'ip_changed': {
      const fromIp = prev?.ip_address ?? '-';
      const toIp = obs.ip_address ?? '-';
      return `IP: ${fromIp} → ${toIp}`;
    }

    case 'offline':
      return `last seen at port ${obs.port ?? '-'}`;

    case 'online':
      return `back on port ${obs.port ?? '-'}`;

    default:
      return '';
  }
}

// ---------------------------------------------------------------------------
// Sub-components
// ---------------------------------------------------------------------------

interface TimelineNodeProps {
  obs: DeviceObservation;
  prev: DeviceObservation | null;
  isLast: boolean;
}

const TimelineNode: React.FC<TimelineNodeProps> = ({ obs, prev, isLast }) => {
  const dotColor = EVENT_DOT_COLOR[obs.event_type];
  const label = EVENT_LABEL[obs.event_type];
  const summary = computeSummary(obs, prev);

  let relativeTime: string;
  try {
    relativeTime = formatDistanceToNow(new Date(obs.observed_at), {
      addSuffix: true,
    });
  } catch {
    relativeTime = obs.observed_at;
  }

  return (
    <TimelineItem>
      <TimelineSeparator>
        <TimelineDot color={dotColor} />
        {!isLast && <TimelineConnector />}
      </TimelineSeparator>
      <TimelineContent sx={{ py: '6px', px: 2 }}>
        <Typography variant="subtitle2" component="span" sx={{
          fontWeight: "bold"
        }}>
          {label}
        </Typography>
        <Typography
          variant="body2"
          component="span"
          sx={{
            color: "text.secondary",
            ml: 1
          }}>
          {relativeTime}
        </Typography>
        {summary && (
          <Typography
            variant="body2"
            sx={{
              color: "text.primary",
              mt: 0.5
            }}>
            {summary}
          </Typography>
        )}
      </TimelineContent>
    </TimelineItem>
  );
};

// ---------------------------------------------------------------------------
// Presence sparkline
// ---------------------------------------------------------------------------
// Derived from the fetched observations array - no extra API call required.
// Each bar represents one day in the last 30 days (left = oldest, right = now).
// Bar height = full when the device was seen that day, empty when not.
// A native SVG tooltip (via foreignObject-free <title>) shows date + count.

const SPARKLINE_DAYS = 30;
const SPARKLINE_W = 280;
const SPARKLINE_H = 60;
const BAR_GAP = 2;
const BAR_W = Math.floor((SPARKLINE_W - (SPARKLINE_DAYS - 1) * BAR_GAP) / SPARKLINE_DAYS);

interface PresenceDay {
  date: string; // YYYY-MM-DD
  count: number;
}

function buildPresenceDays(observations: DeviceObservation[]): PresenceDay[] {
  const today = new Date();
  // Build a map date -> count from observations (filter="all" fetch, up to 200 rows)
  const counts: Record<string, number> = {};
  for (const obs of observations) {
    const day = obs.observed_at.slice(0, 10);
    counts[day] = (counts[day] ?? 0) + 1;
  }
  // Fill the 30-day window
  const days: PresenceDay[] = [];
  for (let i = SPARKLINE_DAYS - 1; i >= 0; i--) {
    const d = new Date(today);
    d.setDate(d.getDate() - i);
    const key = d.toISOString().slice(0, 10);
    days.push({ date: key, count: counts[key] ?? 0 });
  }
  return days;
}

interface PresenceSparklineProps {
  observations: DeviceObservation[];
}

const PresenceSparkline: React.FC<PresenceSparklineProps> = ({ observations }) => {
  const [tooltip, setTooltip] = useState<{ x: number; y: number; text: string } | null>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const dv = useDataviz();

  if (observations.length === 0) {
    return (
      <Box
        sx={{
          px: 2,
          py: 1.5,
          borderBottom: 1,
          borderColor: 'divider',
          bgcolor: 'action.hover',
          borderRadius: 0,
        }}
      >
        <Typography variant="caption" sx={{
          color: "text.secondary"
        }}>
          Timeline available after the next scan - no observations recorded yet.
        </Typography>
      </Box>
    );
  }

  const days = buildPresenceDays(observations);
  const maxCount = Math.max(...days.map((d) => d.count), 1);

  const handleMouseEnter = (
    e: React.MouseEvent<SVGRectElement>,
    day: PresenceDay
  ) => {
    const svgRect = svgRef.current?.getBoundingClientRect();
    if (!svgRect) return;
    const x = e.clientX - svgRect.left;
    const y = e.clientY - svgRect.top;
    const label =
      day.count === 0
        ? `${day.date}: not seen`
        : `${day.date}: ${day.count} observation${day.count !== 1 ? 's' : ''}`;
    setTooltip({ x, y, text: label });
  };

  const handleMouseLeave = () => setTooltip(null);

  return (
    <Box
      sx={{
        px: 2,
        py: 1,
        borderBottom: 1,
        borderColor: 'divider',
      }}
    >
      <Typography
        variant="caption"
        sx={{
          color: "text.secondary",
          display: "block",
          mb: 0.5
        }}>
        Presence - last 30 days
      </Typography>
      <Box sx={{ position: 'relative', display: 'inline-block' }}>
        <svg
          ref={svgRef}
          width={SPARKLINE_W}
          height={SPARKLINE_H}
          role="img"
          aria-label="Device presence over last 30 days"
        >
          {days.map((day, i) => {
            const x = i * (BAR_W + BAR_GAP);
            const barH = day.count === 0
              ? 4
              : Math.max(4, Math.round((day.count / maxCount) * SPARKLINE_H));
            const y = SPARKLINE_H - barH;
            // Seen days are navy and tall; unseen days a short decorative bar.
            const fill = day.count === 0 ? dv.muted : dv.primary;
            return (
              <rect
                key={day.date}
                x={x}
                y={y}
                width={BAR_W}
                height={barH}
                fill={fill}
                rx={1}
                onMouseEnter={(e) => handleMouseEnter(e, day)}
                onMouseLeave={handleMouseLeave}
                style={{ cursor: 'default' }}
              />
            );
          })}
        </svg>
        {tooltip && (
          <Box
            sx={{
              position: 'absolute',
              left: tooltip.x + 8,
              top: tooltip.y - 24,
              bgcolor: 'grey.800',
              color: 'white',
              px: 1,
              py: 0.25,
              borderRadius: 1,
              fontSize: '0.7rem',
              pointerEvents: 'none',
              whiteSpace: 'nowrap',
              // Local stacking context inside the Drawer Paper (position: relative
              // wrapper). 10 is sufficient to float above sibling SVG elements.
              zIndex: 10,
            }}
          >
            {tooltip.text}
          </Box>
        )}
      </Box>
    </Box>
  );
};

// ---------------------------------------------------------------------------
// Main component
// ---------------------------------------------------------------------------

interface DeviceTimelineDrawerProps {
  device: Device | null;
  open: boolean;
  onClose: () => void;
}

export const DeviceTimelineDrawer: React.FC<DeviceTimelineDrawerProps> = ({
  device,
  open,
  onClose,
}) => {
  const [filter, setFilter] = useState<FilterValue>('all');
  const [observations, setObservations] = useState<DeviceObservation[]>([]);
  const [loading, setLoading] = useState(false);
  const [fetchError, setFetchError] = useState<string | null>(null);

  const fetchHistory = useCallback(async () => {
    if (!device) return;
    setLoading(true);
    setFetchError(null);
    try {
      const data = await deviceApi.getHistory(device.id, {
        event_type: filter === 'all' ? undefined : filter,
        limit: HISTORY_LIMIT,
      });
      setObservations(data);
    } catch (err) {
      setFetchError(
        err instanceof Error ? err.message : 'Failed to load history'
      );
    } finally {
      setLoading(false);
    }
  }, [device, filter]);

  // Fetch on open or filter change
  useEffect(() => {
    if (open && device) {
      fetchHistory();
    }
  }, [open, device, fetchHistory]);

  // Reset filter when drawer closes so re-opening starts at "All"
  const handleClose = () => {
    setFilter('all');
    setObservations([]);
    setFetchError(null);
    onClose();
  };

  const handleFilterChange = (value: FilterValue) => {
    setFilter(value);
  };

  // Build the prev-pointer map (observations is newest-first, so prev of i is i+1)
  const prevMap: (DeviceObservation | null)[] = observations.map(
    (_, i) => observations[i + 1] ?? null
  );

  return (
    <Drawer
      anchor="right"
      open={open}
      onClose={handleClose}
      slotProps={{
        paper: { sx: { width: DRAWER_WIDTH } }
      }}
    >
      {/* Header */}
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          px: 2,
          py: 1.5,
          borderBottom: 1,
          borderColor: 'divider',
        }}
      >
        <Box>
          <Typography variant="h6" component="div">
            Change History
          </Typography>
          {device && (
            <Typography variant="body2" sx={{
              color: "text.secondary"
            }}>
              {device.mac_address}
              {device.ip_address ? ` · ${device.ip_address}` : ''}
              {device.port ? ` · port ${device.port}` : ''}
              {device.vendor ? ` · ${device.vendor}` : ''}
              {device.os_version ? ` · OS ${device.os_version}` : ''}
            </Typography>
          )}
        </Box>
        <IconButton aria-label="close history drawer" onClick={handleClose}>
          <CloseIcon />
        </IconButton>
      </Box>
      {/* Presence sparkline - shown only when not loading and no error */}
      {!loading && !fetchError && (
        <PresenceSparkline observations={observations} />
      )}
      {/* Filter chip strip */}
      <Box
        sx={{
          px: 2,
          py: 1,
          display: 'flex',
          flexWrap: 'wrap',
          gap: 1,
          borderBottom: 1,
          borderColor: 'divider',
        }}
      >
        {FILTER_CHIPS.map((chip) => (
          <Chip
            key={chip.value}
            label={chip.label}
            size="small"
            color={filter === chip.value ? 'primary' : 'default'}
            variant={filter === chip.value ? 'filled' : 'outlined'}
            onClick={() => handleFilterChange(chip.value)}
          />
        ))}
      </Box>
      {/* Body */}
      <Box sx={{ flex: 1, overflowY: 'auto', px: 1, py: 1 }}>
        {/* Loading skeletons */}
        {loading && (
          <Box sx={{ px: 2, py: 1 }}>
            {[...Array(5)].map((_, i) => (
              <Skeleton
                key={i}
                variant="rectangular"
                height={56}
                sx={{ mb: 1.5, borderRadius: 1 }}
              />
            ))}
          </Box>
        )}

        {/* Error */}
        {!loading && fetchError && (
          <Box sx={{ p: 2 }}>
            <Alert severity="error">{fetchError}</Alert>
          </Box>
        )}

        {/* Empty state */}
        {!loading && !fetchError && observations.length === 0 && (
          <Box
            sx={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              height: 200,
              px: 3,
            }}
          >
            <Typography variant="body2" align="center" sx={{
              color: "text.secondary"
            }}>
              No change history recorded yet for this device.
            </Typography>
          </Box>
        )}

        {/* Timeline */}
        {!loading && !fetchError && observations.length > 0 && (
          <Timeline sx={{ px: 0, py: 0, m: 0 }}>
            {observations.map((obs, i) => (
              <TimelineNode
                key={obs.id}
                obs={obs}
                prev={prevMap[i]}
                isLast={i === observations.length - 1}
              />
            ))}
          </Timeline>
        )}
      </Box>
      {/* Footer hint when at the limit */}
      {!loading && observations.length >= HISTORY_LIMIT && (
        <Box
          sx={{
            px: 2,
            py: 1,
            borderTop: 1,
            borderColor: 'divider',
            textAlign: 'center',
          }}
        >
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>
            Showing latest {HISTORY_LIMIT} events
          </Typography>
        </Box>
      )}
    </Drawer>
  );
};
