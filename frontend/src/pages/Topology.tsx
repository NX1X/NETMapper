// Topology Page: LLDP/CDP network graph using react-flow
//
// Nodes = managed switches.
// External neighbor nodes = LLDP neighbors whose IP does not match any switch.
// Edges = neighbour relationships with port labels; bidirectional links are
// deduplicated to a single edge.
//
// Optional features (layered on top - base behaviour unchanged when
// no feature is active):
//   - SearchFilterBar: live text search + VLAN multi-select, encoded in URL hash.
//   - L2 PathTraceDialog: BFS path trace between two switches.
//   - Heatmap overlays: Utilisation / Errors / Last-seen / VLAN edge colouring.
//   - ExportMenu: SVG download + Mermaid clipboard copy (PNG deferred to 1.x).
//   - TopologyMiniMap: toggleable mini-map wrapper.
//   - BookmarkedViewsDrawer: localStorage view bookmarks.

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import ReactFlow, {
  Background,
  Controls,
  type Node,
  type Edge,
  type NodeTypes,
  type NodeProps,
  Handle,
  Position,
  useNodesState,
  useEdgesState,
  useReactFlow,
  ReactFlowProvider,
  useViewport,
} from 'reactflow';
import 'reactflow/dist/style.css';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Chip,
  Divider,
  Drawer,
  FormControl,
  FormControlLabel,
  IconButton,
  List,
  ListItem,
  ListItemText,
  Radio,
  RadioGroup,
  Switch as MuiSwitch,
  Tooltip,
  Typography,
  useMediaQuery,
} from '@mui/material';
import {
  Bookmark as BookmarkIcon,
  Close as CloseIcon,
  DeviceHub as TraceIcon,
  Refresh as RefreshIcon,
  HelpOutlined as HelpIcon,
} from '@mui/icons-material';
import { ContextHelpDrawer } from '../components/ContextHelpDrawer';
import { PageTour } from '../components/PageTour';
import { getTourForPage, isTourSeen } from '../hooks/usePageTours';
import { neighborApi, switchApi, alertApi } from '../services/api';
import { VlanHeatmapLegend } from '../components/VlanHeatmapLegend';
import { PageSettingsLink } from '../components/PageSettingsLink';
import { switchHeatmapColor } from '../utils/vlanHeatmapUtils';
import { usePolling } from '../hooks/usePolling';
import type { AppAlert, Neighbor, Switch } from '../types';
import { formatDistanceToNow, differenceInHours, differenceInDays } from 'date-fns';
import { useTopologyFilters } from '../hooks/useTopologyFilters';
import { SearchFilterBar } from '../components/topology/SearchFilterBar';
import { PathTraceDialog, type PathHop } from '../components/topology/PathTraceDialog';
import { HeatmapLegend, type HeatmapMode } from '../components/topology/HeatmapLegend';
import { ExportMenu } from '../components/topology/ExportMenu';
import { TopologyMiniMap } from '../components/topology/MiniMap';
import { BookmarkedViewsDrawer, type BookmarkEntry } from '../components/topology/BookmarkedViewsDrawer';

// ---------------------------------------------------------------------------
// Freshness colour helper
// ---------------------------------------------------------------------------
function switchFreshnessColor(lastScan: string | null): string {
  if (!lastScan) return '#ef5350'; // red - never scanned
  const scannedAt = new Date(lastScan);
  const now = new Date();
  if (differenceInHours(now, scannedAt) < 1) return '#66bb6a'; // green
  if (differenceInDays(now, scannedAt) < 1) return '#ffa726'; // amber
  return '#ef5350'; // red
}

// ---------------------------------------------------------------------------
// Heatmap edge colour helpers
// ---------------------------------------------------------------------------

// STUB: utilisation is randomised until real interface metrics ship.
// Replace this with a real metrics API call when available.
function utilisationColor(edgeId: string): string {
  // Deterministic pseudo-random per edge so re-renders don't flicker.
  let h = 0;
  for (let i = 0; i < edgeId.length; i++) h = (h * 31 + edgeId.charCodeAt(i)) >>> 0;
  const ratio = (h % 100) / 100; // 0..1
  // Interpolate green (0%) -> amber (50%) -> red (100%)
  if (ratio < 0.5) {
    const t = ratio * 2;
    return lerpColor('#66bb6a', '#ffa726', t);
  }
  const t = (ratio - 0.5) * 2;
  return lerpColor('#ffa726', '#ef5350', t);
}

// Linear interpolation between two hex colours.
function lerpColor(a: string, b: string, t: number): string {
  const parse = (hex: string) => [
    parseInt(hex.slice(1, 3), 16),
    parseInt(hex.slice(3, 5), 16),
    parseInt(hex.slice(5, 7), 16),
  ];
  const [ar, ag, ab] = parse(a);
  const [br, bg, bb] = parse(b);
  const r = Math.round(ar + (br - ar) * t);
  const g = Math.round(ag + (bg - ag) * t);
  const bl = Math.round(ab + (bb - ab) * t);
  return `#${r.toString(16).padStart(2, '0')}${g.toString(16).padStart(2, '0')}${bl.toString(16).padStart(2, '0')}`;
}

// Gradient from green (today) to red (>30 days ago) for last-seen heatmap.
function lastSeenColor(lastSeen1: string | null, lastSeen2: string | null): string {
  const age = (ls: string | null): number => {
    if (!ls) return 30;
    return Math.min(differenceInDays(new Date(), new Date(ls)), 30);
  };
  const maxAge = Math.max(age(lastSeen1), age(lastSeen2));
  const t = maxAge / 30; // 0 = today (green), 1 = >=30d (red)
  return lerpColor('#66bb6a', '#ef5350', t);
}

// Assign a stable colour per VLAN string.
const VLAN_PALETTE = [
  '#1976d2', '#388e3c', '#f57c00', '#7b1fa2', '#0288d1',
  '#c62828', '#00796b', '#5d4037', '#455a64', '#ad1457',
];
function vlanColor(vlan: string, vlanColorMap: Map<string, string>): string {
  if (!vlanColorMap.has(vlan)) {
    vlanColorMap.set(vlan, VLAN_PALETTE[vlanColorMap.size % VLAN_PALETTE.length]);
  }
  return vlanColorMap.get(vlan)!;
}

// ---------------------------------------------------------------------------
// Custom node: managed switch
// ---------------------------------------------------------------------------
interface SwitchNodeData {
  label: string;
  vendor: string;
  ip: string;
  lastScan: string | null;
  color: string;
  /** When defined, VLAN heatmap background overrides the default white background. */
  heatmapColor?: string;
  dimmed?: boolean;
  highlighted?: boolean;
  onPath?: boolean;
}

// Exported so the dark-mode colour contract can be tested directly.
export const SwitchNode: React.FC<NodeProps<SwitchNodeData>> = ({ data, selected }) => {
  // Disable opacity transition for users who prefer reduced motion.
  const prefersReducedMotion = useMediaQuery('(prefers-reduced-motion: reduce)');
  const ringColor = data.onPath
    ? '#ffa726'
    : data.highlighted
    ? '#ffeb3b'
    : selected
    ? '#1976d2'
    : data.color;

  const opacity = data.dimmed ? 0.25 : 1;

  return (
    <Box
      sx={(theme) => ({
        // Was a hardcoded '#fff'. In dark mode the label Typography inherits
        // the theme's near-white text colour, so every switch node rendered as
        // white text on a white card and the whole graph was unreadable.
        // A heatmap colour is deliberate data, so it still wins, but then the
        // text colour has to be derived from it rather than from the theme.
        background: data.heatmapColor ?? theme.palette.background.paper,
        color: data.heatmapColor
          ? theme.palette.getContrastText(data.heatmapColor)
          : theme.palette.text.primary,
        border: `2px solid ${ringColor}`,
        borderRadius: 1,
        p: 1,
        minWidth: 160,
        maxWidth: 200,
        boxShadow:
          data.highlighted || data.onPath
            ? `0 0 0 3px ${ringColor}44`
            : selected
            ? '0 0 0 3px rgba(25,118,210,0.25)'
            : '0 1px 4px rgba(0,0,0,0.18)',
        cursor: 'pointer',
        opacity,
        transition: prefersReducedMotion ? 'none' : 'opacity 0.2s',
      })}
    >
      <Handle type="target" position={Position.Top} style={{ background: data.color }} />
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, mb: 0.5 }}>
        <Box
          sx={{
            width: 10,
            height: 10,
            borderRadius: '50%',
            background: data.color,
            flexShrink: 0,
          }}
        />
        <Typography variant="body2" noWrap title={data.label} sx={{
          fontWeight: 700
        }}>
          {data.label}
        </Typography>
      </Box>
      <Typography
        variant="caption"
        noWrap
        sx={{
          color: "text.secondary",
          display: "block"
        }}>
        {data.vendor}
      </Typography>
      <Typography
        variant="caption"
        noWrap
        sx={{
          color: "text.secondary",
          display: "block"
        }}>
        {data.ip}
      </Typography>
      <Handle type="source" position={Position.Bottom} style={{ background: data.color }} />
    </Box>
  );
};

// ---------------------------------------------------------------------------
// Custom node: external (unmanaged) neighbor
// ---------------------------------------------------------------------------
interface ExternalNodeData {
  label: string;
  dimmed?: boolean;
  onPath?: boolean;
}

const ExternalNode: React.FC<NodeProps<ExternalNodeData>> = ({ data, selected }) => {
  // Disable opacity transition for users who prefer reduced motion.
  const prefersReducedMotion = useMediaQuery('(prefers-reduced-motion: reduce)');
  const opacity = data.dimmed ? 0.25 : 1;
  const borderColor = data.onPath ? '#ffa726' : selected ? '#1976d2' : '#90a4ae';

  return (
    <Box
      sx={{
        background: 'transparent',
        border: `1.5px dashed ${borderColor}`,
        borderRadius: 1,
        p: 0.75,
        minWidth: 120,
        maxWidth: 160,
        cursor: 'pointer',
        opacity,
        transition: prefersReducedMotion ? 'none' : 'opacity 0.2s',
      }}
    >
      <Handle type="target" position={Position.Top} style={{ background: '#90a4ae' }} />
      <Typography
        variant="caption"
        noWrap
        title={data.label}
        sx={{
          color: "text.secondary",
          fontStyle: "italic"
        }}>
        {data.label}
      </Typography>
      <Handle type="source" position={Position.Bottom} style={{ background: '#90a4ae' }} />
    </Box>
  );
};

const nodeTypes: NodeTypes = {
  switchNode: SwitchNode,
  externalNode: ExternalNode,
};

// ---------------------------------------------------------------------------
// Graph builder
// ---------------------------------------------------------------------------
interface GraphData {
  nodes: Node[];
  edges: Edge[];
}

function buildGraph(switches: Switch[], neighbors: Neighbor[]): GraphData {
  // Build a lookup: ip_address -> switch id (for matching neighbor IPs)
  const switchByIp = new Map<string, number>();
  switches.forEach((sw) => {
    switchByIp.set(sw.ip_address, sw.id);
  });

  // Collect external nodes (keyed by neighbor_device + neighbor_ip to dedup)
  const externalNodeMap = new Map<string, { label: string; key: string }>();
  const getExternalKey = (n: Neighbor): string =>
    `ext:${n.neighbor_device ?? ''}:${n.neighbor_ip ?? ''}`;

  // Track edges with a canonical key to deduplicate bidirectional pairs.
  // Canonical key: sort the two switch ids (or external node keys) so A->B
  // and B->A produce the same key.
  const edgeSeen = new Set<string>();
  const edges: Edge[] = [];

  neighbors.forEach((n) => {
    const sourceSwitchId = n.switch_id;
    const neighborSwitchId = n.neighbor_ip
      ? switchByIp.get(n.neighbor_ip)
      : undefined;

    const sourceNodeId = `sw-${sourceSwitchId}`;
    let targetNodeId: string;

    if (neighborSwitchId !== undefined) {
      // Managed switch neighbor
      targetNodeId = `sw-${neighborSwitchId}`;
    } else {
      // External neighbor
      const extKey = getExternalKey(n);
      if (!externalNodeMap.has(extKey)) {
        externalNodeMap.set(extKey, {
          label: n.neighbor_device ?? n.neighbor_ip ?? 'Unknown',
          key: extKey,
        });
      }
      targetNodeId = `ext-${extKey}`;
    }

    // Build canonical edge key (sort to dedup bidirectional)
    const [a, b] = [sourceNodeId, targetNodeId].sort();
    const edgeKey = `${a}|${b}`;
    if (edgeSeen.has(edgeKey)) return;
    edgeSeen.add(edgeKey);

    const label =
      n.local_port && n.neighbor_port
        ? `${n.local_port} -> ${n.neighbor_port}`
        : n.local_port ?? '';

    edges.push({
      id: `edge-${edgeKey}`,
      source: sourceNodeId,
      target: targetNodeId,
      label,
      labelStyle: { fontSize: 10 },
      style: { stroke: '#90a4ae', strokeWidth: 1.5 },
      animated: false,
    });
  });

  // Layout: arrange switch nodes in a grid, external nodes below
  const SWITCH_COLS = 4;
  const SWITCH_X_GAP = 240;
  const SWITCH_Y_GAP = 160;
  const EXTERNAL_Y_START = SWITCH_Y_GAP * Math.ceil(switches.length / SWITCH_COLS) + 80;
  const EXTERNAL_X_GAP = 200;

  const nodes: Node[] = [];

  switches.forEach((sw, idx) => {
    const col = idx % SWITCH_COLS;
    const row = Math.floor(idx / SWITCH_COLS);
    nodes.push({
      id: `sw-${sw.id}`,
      type: 'switchNode',
      position: { x: col * SWITCH_X_GAP + 40, y: row * SWITCH_Y_GAP + 40 },
      data: {
        label: sw.name,
        vendor: sw.device_type,
        ip: sw.ip_address,
        lastScan: sw.last_scan,
        color: switchFreshnessColor(sw.last_scan),
      },
    });
  });

  let extIdx = 0;
  externalNodeMap.forEach((ext) => {
    const col = extIdx % SWITCH_COLS;
    const row = Math.floor(extIdx / SWITCH_COLS);
    nodes.push({
      id: `ext-${ext.key}`,
      type: 'externalNode',
      position: {
        x: col * EXTERNAL_X_GAP + 40,
        y: EXTERNAL_Y_START + row * 120,
      },
      data: { label: ext.label },
    });
    extIdx++;
  });

  return { nodes, edges };
}

// ---------------------------------------------------------------------------
// Search/filter helpers
// ---------------------------------------------------------------------------

// Check whether a switch matches a text search query.
function switchMatchesQuery(sw: Switch, query: string): boolean {
  if (!query) return true;
  const q = query.toLowerCase();
  return (
    sw.name.toLowerCase().includes(q) ||
    sw.ip_address.toLowerCase().includes(q) ||
    (sw.device_type ?? '').toLowerCase().includes(q)
  );
}

// ---------------------------------------------------------------------------
// Side panel
// ---------------------------------------------------------------------------
interface SidePanelProps {
  sw: Switch | null;
  neighbors: Neighbor[];
  onClose: () => void;
  /** Current follow target (switch name/IP). */
  followingTarget?: string | null;
  /** Callback to start following a switch node. */
  onFollow?: (target: string) => void;
}

const SidePanel: React.FC<SidePanelProps> = ({ sw, neighbors, onClose, followingTarget, onFollow }) => {
  const swNeighbors = sw ? neighbors.filter((n) => n.switch_id === sw.id) : [];

  return (
    <Drawer
      anchor="right"
      open={sw !== null}
      onClose={onClose}
      slotProps={{
        paper: { sx: { width: 360, p: 2 } }
      }}
    >
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1 }}>
        <Typography variant="h6">{sw?.name ?? ''}</Typography>
        <IconButton onClick={onClose} size="small" aria-label="close panel">
          <CloseIcon />
        </IconButton>
      </Box>
      <Divider sx={{ mb: 2 }} />
      {sw && (
        <>
          <Box sx={{ mb: 2 }}>
            <Typography variant="body2" sx={{
              color: "text.secondary"
            }}>IP Address</Typography>
            <Typography variant="body1">{sw.ip_address}</Typography>
          </Box>
          <Box sx={{ mb: 2 }}>
            <Typography variant="body2" sx={{
              color: "text.secondary"
            }}>Device Type</Typography>
            <Typography variant="body1">{sw.device_type}</Typography>
          </Box>
          <Box sx={{ mb: 2 }}>
            <Typography variant="body2" sx={{
              color: "text.secondary"
            }}>Status</Typography>
            <Chip
              label={sw.is_active ? 'Active' : 'Inactive'}
              color={sw.is_active ? 'success' : 'default'}
              size="small"
            />
          </Box>
          <Box sx={{ mb: 2 }}>
            <Typography variant="body2" sx={{
              color: "text.secondary"
            }}>Last Scan</Typography>
            <Typography variant="body1">
              {sw.last_scan
                ? formatDistanceToNow(new Date(sw.last_scan), { addSuffix: true })
                : 'Never'}
            </Typography>
          </Box>
          {/* Follow this switch in the topology. */}
          {onFollow && (
            <Box sx={{ mb: 2 }}>
              <Button
                size="small"
                variant="outlined"
                onClick={() => {
                  onFollow(sw.name);
                  onClose();
                }}
              >
                {followingTarget === sw.name ? 'Following (click to re-center)' : 'Follow this node'}
              </Button>
            </Box>
          )}
          <Divider sx={{ mb: 1 }} />
          <Typography variant="subtitle2" sx={{ mb: 1 }}>
            Neighbors ({swNeighbors.length})
          </Typography>
          {swNeighbors.length === 0 ? (
            <Typography variant="body2" sx={{
              color: "text.secondary"
            }}>
              No neighbors discovered.
            </Typography>
          ) : (
            <List dense disablePadding>
              {swNeighbors.map((n) => (
                <ListItem key={n.id} disablePadding sx={{ mb: 1 }}>
                  <ListItemText
                    primary={n.neighbor_device ?? n.neighbor_ip ?? 'Unknown'}
                    secondary={`${n.local_port} -> ${n.neighbor_port ?? '?'} | ${n.neighbor_ip ?? 'no IP'}`}
                  />
                </ListItem>
              ))}
            </List>
          )}
        </>
      )}
    </Drawer>
  );
};

// ---------------------------------------------------------------------------
// Inner component (needs ReactFlowProvider context)
// ---------------------------------------------------------------------------
interface TopologyInnerProps {
  switches: Switch[];
  neighbors: Neighbor[];
  alerts: AppAlert[];
  loading: boolean;
  onNavigate: (page: string) => void;
  // Controlled trace + bookmark open state passed from the outer
  // header toolbar so those buttons work without needing Provider context.
  traceOpen: boolean;
  onTraceClose: () => void;
  bookmarkOpen: boolean;
  onBookmarkClose: () => void;
}

const TopologyInner: React.FC<TopologyInnerProps> = ({
  switches,
  neighbors,
  alerts,
  loading,
  onNavigate,
  traceOpen,
  onTraceClose,
  bookmarkOpen,
  onBookmarkClose,
}) => {
  const [selectedSwitch, setSelectedSwitch] = useState<Switch | null>(null);
  const { fitView, setCenter, setViewport } = useReactFlow();
  const viewport = useViewport();

  // Follow MAC mode - auto-pan to a node on each data refresh.
  const [followingMac, setFollowingMac] = useState<string | null>(null);

  // URL-hash filter state
  const [filters, setFilters, clearFilters] = useTopologyFilters('topology');

  // Heatmap mode
  const [heatmapMode, setHeatmapMode] = useState<HeatmapMode>('none');

  // VLAN heatmap toggle (off by default; independent from edge heatmap)
  const [vlanHeatmapOn, setVlanHeatmapOn] = useState(false);

  // Active VLAN filter - null means "All", otherwise shows only switches
  // with >0 devices in that VLAN.
  const [activeVlanFilter, setActiveVlanFilter] = useState<string | null>(null);

  // Path trace result
  const [tracedPath, setTracedPath] = useState<PathHop[] | null>(null);

  // Stable vlan colour map (persists across renders in this component's lifetime).
  const vlanColorMap = useMemo(() => new Map<string, string>(), []);

  const { nodes: initialNodes, edges: initialEdges } = useMemo(
    () => buildGraph(switches, neighbors),
    [switches, neighbors]
  );

  const [nodes, setNodes, onNodesChange] = useNodesState(initialNodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(initialEdges);

  // Sync nodes/edges when data changes.
  useEffect(() => {
    const { nodes: n, edges: e } = buildGraph(switches, neighbors);
    setNodes(n);
    setEdges(e);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [switches, neighbors]);

  // ---------------------------------------------------------------------------
  // Compute the union of all VLANs present across all switches.
  // Used for the VLAN filter chip strip.
  // ---------------------------------------------------------------------------
  const allVlans = useMemo(() => {
    const vlanSet = new Set<string>();
    switches.forEach((sw) => {
      if (sw.vlan_device_counts) {
        Object.keys(sw.vlan_device_counts).forEach((v) => vlanSet.add(v));
      }
    });
    return Array.from(vlanSet).sort((a, b) => {
      // Sort numerically when both are numeric strings, else lexically.
      const na = Number(a);
      const nb = Number(b);
      if (!isNaN(na) && !isNaN(nb)) return na - nb;
      return a.localeCompare(b);
    });
  }, [switches]);

  // Set of switch node IDs that pass the active VLAN chip filter.
  // When activeVlanFilter is null all switches pass.
  const vlanFilteredNodeIds = useMemo(() => {
    if (!activeVlanFilter) return null; // null = no filter
    const s = new Set<string>();
    switches.forEach((sw) => {
      const count = sw.vlan_device_counts?.[activeVlanFilter] ?? 0;
      if (count > 0) s.add(`sw-${sw.id}`);
    });
    return s;
  }, [activeVlanFilter, switches]);

  // ---------------------------------------------------------------------------
  // Build the set of node IDs that match the current search/VLAN filter.
  // Matching nodes get a yellow highlight ring; non-matching nodes are dimmed.
  // ---------------------------------------------------------------------------
  const { matchedNodeIds, hasActiveFilter } = useMemo(() => {
    const q = filters.query.trim().toLowerCase();
    const vlanFilter = filters.vlans;
    const hasFilter = q.length > 0 || vlanFilter.length > 0 || activeVlanFilter !== null;

    if (!hasFilter) {
      return { matchedNodeIds: new Set<string>(), hasActiveFilter: false };
    }

    const matched = new Set<string>();
    switches.forEach((sw) => {
      const nameMatch = switchMatchesQuery(sw, q);
      // Also gate by the VLAN chip filter when active.
      const vlanPass = vlanFilteredNodeIds === null || vlanFilteredNodeIds.has(`sw-${sw.id}`);
      if (nameMatch && vlanPass) matched.add(`sw-${sw.id}`);
    });

    return { matchedNodeIds: matched, hasActiveFilter: true };
  }, [filters, switches, activeVlanFilter, vlanFilteredNodeIds]);

  // ---------------------------------------------------------------------------
  // Path trace: set of nodeIds on the traced path.
  // ---------------------------------------------------------------------------
  const pathNodeIds = useMemo(() => {
    if (!tracedPath) return new Set<string>();
    return new Set(tracedPath.map((h) => `sw-${h.switchId}`));
  }, [tracedPath]);

  // Build a map from switch id -> heatmap colour for O(1) lookup below.
  const switchHeatmapColorMap = useMemo(() => {
    if (!vlanHeatmapOn) return new Map<number, string>();
    const m = new Map<number, string>();
    switches.forEach((sw) => {
      m.set(sw.id, switchHeatmapColor(sw.vlan_device_counts));
    });
    return m;
  }, [vlanHeatmapOn, switches]);

  // ---------------------------------------------------------------------------
  // Apply visual overlays (filter dimming, path highlighting, heatmap colours).
  // ---------------------------------------------------------------------------
  const nodesWithOverlays = useMemo<Node[]>(() => {
    return nodes.map((node) => {
      const onPath = pathNodeIds.has(node.id);
      const highlighted = hasActiveFilter ? matchedNodeIds.has(node.id) : false;
      const dimmed = hasActiveFilter
        ? !matchedNodeIds.has(node.id)
        : tracedPath !== null && !pathNodeIds.has(node.id);

      // VLAN heatmap background colour for switch nodes.
      let heatmapColor: string | undefined;
      if (vlanHeatmapOn && node.type === 'switchNode') {
        const swId = parseInt(node.id.replace('sw-', ''), 10);
        heatmapColor = switchHeatmapColorMap.get(swId);
      }

      return {
        ...node,
        data: {
          ...node.data,
          highlighted,
          dimmed,
          onPath,
          ...(heatmapColor !== undefined ? { heatmapColor } : {}),
        },
      };
    });
  }, [nodes, matchedNodeIds, hasActiveFilter, pathNodeIds, tracedPath, vlanHeatmapOn, switchHeatmapColorMap]);

  // ---------------------------------------------------------------------------
  // Heatmap edge colours.
  // ---------------------------------------------------------------------------
  const switchById = useMemo(() => {
    const m = new Map<number, Switch>();
    switches.forEach((sw) => m.set(sw.id, sw));
    return m;
  }, [switches]);

  // Build a set of switch IDs that have at least one unacknowledged alert.
  const switchIdsWithAlerts = useMemo(() => {
    const s = new Set<number>();
    alerts.forEach((a) => {
      // is_acknowledged === false means the alert is still active.
      if (!a.is_acknowledged) {
        const ctx = a.context ?? {};
        const sid = (ctx as Record<string, unknown>)['switch_id'];
        if (typeof sid === 'number') s.add(sid);
      }
    });
    return s;
  }, [alerts]);

  const edgesWithHeatmap = useMemo<Edge[]>(() => {
    if (heatmapMode === 'none') return edges;

    return edges.map((edge) => {
      let stroke = '#90a4ae';

      switch (heatmapMode) {
        case 'utilisation':
          // STUB: random until real interface utilisation metrics ship.
          stroke = utilisationColor(edge.id);
          break;

        case 'errors': {
          const srcId = edge.source.startsWith('sw-')
            ? parseInt(edge.source.slice(3), 10)
            : null;
          const tgtId = edge.target.startsWith('sw-')
            ? parseInt(edge.target.slice(3), 10)
            : null;
          const hasAlert =
            (srcId !== null && switchIdsWithAlerts.has(srcId)) ||
            (tgtId !== null && switchIdsWithAlerts.has(tgtId));
          stroke = hasAlert ? '#ef5350' : '#66bb6a';
          break;
        }

        case 'last-seen': {
          const srcSw = edge.source.startsWith('sw-')
            ? switchById.get(parseInt(edge.source.slice(3), 10))
            : null;
          const tgtSw = edge.target.startsWith('sw-')
            ? switchById.get(parseInt(edge.target.slice(3), 10))
            : null;
          stroke = lastSeenColor(
            srcSw?.last_scan ?? null,
            tgtSw?.last_scan ?? null
          );
          break;
        }

        case 'vlan': {
          // Use the edge id as a stable key for VLAN colour assignment.
          stroke = vlanColor(edge.id, vlanColorMap);
          break;
        }
      }

      return {
        ...edge,
        style: { ...edge.style, stroke, strokeWidth: 2 },
      };
    });
  }, [edges, heatmapMode, switchIdsWithAlerts, switchById, vlanColorMap]);

  // ---------------------------------------------------------------------------
  // Path trace edges: thicken + amber edges on the traced path.
  // ---------------------------------------------------------------------------
  const edgesWithPathHighlight = useMemo<Edge[]>(() => {
    if (!tracedPath || tracedPath.length < 2) return edgesWithHeatmap;

    const pathEdgeIds = new Set<string>();
    for (let i = 0; i < tracedPath.length - 1; i++) {
      const a = `sw-${tracedPath[i].switchId}`;
      const b = `sw-${tracedPath[i + 1].switchId}`;
      const [x, y] = [a, b].sort();
      pathEdgeIds.add(`edge-${x}|${y}`);
    }

    return edgesWithHeatmap.map((e) => {
      if (pathEdgeIds.has(e.id)) {
        return {
          ...e,
          style: { ...e.style, stroke: '#ffa726', strokeWidth: 3 },
          animated: true,
        };
      }
      // Fade non-path edges when a trace is active.
      return {
        ...e,
        style: { ...e.style, opacity: 0.15 },
      };
    });
  }, [edgesWithHeatmap, tracedPath]);

  // VLAN colour map for the HeatmapLegend in VLAN mode.
  const legendVlanColors = useMemo(() => {
    if (heatmapMode !== 'vlan') return undefined;
    const m = new Map<string, string>();
    edges.forEach((e) => {
      const c = vlanColorMap.get(e.id);
      if (c) m.set(String(e.label ?? e.id), c);
    });
    return m;
  }, [heatmapMode, edges, vlanColorMap]);

  const onNodeClick = useCallback(
    (_event: React.MouseEvent, node: Node) => {
      if (node.type === 'switchNode') {
        const sw = switches.find((s) => `sw-${s.id}` === node.id) ?? null;
        setSelectedSwitch(sw);
      }
    },
    [switches]
  );

  // When followingMac is set, find the node whose label or id matches
  // and pan to it whenever nodes change (i.e., on each data refresh).
  useEffect(() => {
    if (!followingMac) return;
    // Nodes for switches use id = sw-{switchId}. Follow MAC targets a switch
    // node whose name or ip contains the MAC string (best we can do without
    // device-to-switch port mapping in the topology). If nothing matches, skip.
    const target = nodes.find(
      (n) =>
        n.type === 'switchNode' &&
        (
          (n.data as SwitchNodeData).label.toLowerCase().includes(followingMac.toLowerCase()) ||
          (n.data as SwitchNodeData).ip.toLowerCase().includes(followingMac.toLowerCase())
        )
    );
    if (target) {
      setCenter(target.position.x + 80, target.position.y + 40, { zoom: 1.5, duration: 400 });
    }
  }, [followingMac, nodes, setCenter]);

  const handleFitView = useCallback(() => {
    fitView({ padding: 0.1, duration: 400 });
  }, [fitView]);

  const handlePathFound = useCallback((path: PathHop[] | null) => {
    setTracedPath(path);
  }, []);

  const handleLoadBookmark = useCallback(
    (b: BookmarkEntry) => {
      setFilters(b.filters);
      setViewport({ x: b.pan.x, y: b.pan.y, zoom: b.zoom }, { duration: 400 });
    },
    [setFilters, setViewport]
  );

  // Clear path trace when filters change (avoid stale highlighted state).
  useEffect(() => {
    setTracedPath(null);
  }, [filters]);

  if (loading && switches.length === 0) {
    return (
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '60vh' }}>
        <CircularProgress />
      </Box>
    );
  }

  if (switches.length === 0) {
    return (
      <Box
        sx={{
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'center',
          height: '60vh',
          gap: 2,
        }}
      >
        <Typography variant="h6" sx={{
          color: "text.secondary"
        }}>
          No switches configured. Add switches first.
        </Typography>
        <Button variant="contained" onClick={() => onNavigate('switches')}>
          Go to Switches
        </Button>
      </Box>
    );
  }

  return (
    <Box sx={{ position: 'relative' }}>
      {/* Search + filter bar */}
      <SearchFilterBar
        query={filters.query}
        vlans={filters.vlans}
        allVlans={[]}
        onChange={(q, v) => setFilters({ query: q, vlans: v })}
        onClear={clearFilters}
      />
      {/* Heatmap toggle row */}
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1 }}>
        <Typography
          variant="body2"
          sx={{
            color: "text.secondary",
            mr: 0.5
          }}>
          Heatmap:
        </Typography>
        <FormControl size="small">
          <RadioGroup
            row
            value={heatmapMode}
            onChange={(e) => setHeatmapMode(e.target.value as HeatmapMode)}
            aria-label="heatmap mode"
          >
            {(['none', 'utilisation', 'errors', 'last-seen', 'vlan'] as const).map((m) => (
              <FormControlLabel
                key={m}
                value={m}
                control={<Radio size="small" />}
                label={
                  <Typography variant="caption">
                    {m === 'none' ? 'None' : m.charAt(0).toUpperCase() + m.slice(1)}
                  </Typography>
                }
                sx={{ mr: 1 }}
              />
            ))}
          </RadioGroup>
        </FormControl>
      </Box>
      {/* VLAN heatmap toggle */}
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1 }}>
        <FormControlLabel
          control={
            <MuiSwitch
              checked={vlanHeatmapOn}
              onChange={(e) => {
                setVlanHeatmapOn(e.target.checked);
                if (!e.target.checked) setActiveVlanFilter(null);
              }}
              size="small"
              slotProps={{
                input: { 'aria-label': 'VLAN heatmap toggle' }
              }}
            />
          }
          label={
            <Typography variant="body2" sx={{
              color: "text.secondary"
            }}>
              VLAN heatmap
            </Typography>
          }
        />
      </Box>
      {/* Per-VLAN filter chip strip - only shown when heatmap is ON and VLANs exist */}
      {vlanHeatmapOn && allVlans.length > 0 && (
        <Box
          data-testid="vlan-chip-strip"
          sx={{ display: 'flex', alignItems: 'center', gap: 0.5, mb: 1, flexWrap: 'wrap' }}
        >
          <Typography
            variant="caption"
            sx={{
              color: "text.secondary",
              mr: 0.5
            }}>
            Filter by VLAN:
          </Typography>
          <Chip
            key="all"
            label="All"
            size="small"
            color={activeVlanFilter === null ? 'primary' : 'default'}
            onClick={() => setActiveVlanFilter(null)}
            aria-label="Show all VLANs"
          />
          {allVlans.map((vlan) => (
            <Chip
              key={vlan}
              label={`VLAN ${vlan}`}
              size="small"
              color={activeVlanFilter === vlan ? 'primary' : 'default'}
              onClick={() =>
                setActiveVlanFilter((prev) => (prev === vlan ? null : vlan))
              }
              aria-label={`Filter to VLAN ${vlan}`}
            />
          ))}
        </Box>
      )}
      {/* VLAN heatmap legend - shown when heatmap is ON */}
      {vlanHeatmapOn && (
        <Box sx={{ mb: 1 }}>
          <VlanHeatmapLegend />
        </Box>
      )}
      {/* Follow MAC chip - shown when a MAC is being followed. */}
      {followingMac && (
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1 }}>
          <Chip
            label={`Following: ${followingMac}`}
            size="small"
            color="primary"
            onDelete={() => setFollowingMac(null)}
          />
        </Box>
      )}
      {/* Canvas - a sr-only description gives assistive
          technology users a textual summary of the graph. The canvas
          itself is not aria-hidden: React Flow renders focusable
          controls (zoom, fit view, node handles) and hiding a focusable
          subtree from the accessibility tree is an axe violation
          (aria-hidden-focus). React Flow exposes its own aria labels. */}
      <p className="sr-only">
        Network topology graph. Use the search bar above to filter nodes,
        or use the Trace path button to find paths between switches.
        Results are also available on the Switches and Neighbors pages.
      </p>
      <Box sx={{ height: 'calc(100vh - 290px)', width: '100%', position: 'relative' }}>
        <ReactFlow
          nodes={nodesWithOverlays}
          edges={edgesWithPathHighlight}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onNodeClick={onNodeClick}
          nodeTypes={nodeTypes}
          fitView
          fitViewOptions={{ padding: 0.15 }}
          minZoom={0.2}
          maxZoom={2}
          deleteKeyCode={null}
        >
          <Background color="#e0e0e0" gap={20} />
          <Controls onFitView={handleFitView} />
          <TopologyMiniMap
            nodeColor={(node) => {
              if (node.type === 'switchNode') {
                return (node.data as SwitchNodeData).color;
              }
              return '#90a4ae';
            }}
          />
        </ReactFlow>

        {/* Heatmap legend (bottom-right, inside canvas box) */}
        <HeatmapLegend mode={heatmapMode} vlanColors={legendVlanColors} />
      </Box>
      {/* Path trace dialog */}
      <PathTraceDialog
        open={traceOpen}
        onClose={onTraceClose}
        switches={switches}
        neighbors={neighbors}
        onPathFound={handlePathFound}
      />
      {/* Bookmark drawer */}
      <BookmarkedViewsDrawer
        open={bookmarkOpen}
        onClose={onBookmarkClose}
        currentFilters={filters}
        currentZoom={viewport.zoom}
        currentPan={{ x: viewport.x, y: viewport.y }}
        onLoad={handleLoadBookmark}
      />
      <SidePanel
        sw={selectedSwitch}
        neighbors={neighbors}
        onClose={() => setSelectedSwitch(null)}
        followingTarget={followingMac}
        onFollow={setFollowingMac}
      />
    </Box>
  );
};

// ---------------------------------------------------------------------------
// Public export (wraps TopologyInner in ReactFlowProvider)
// ---------------------------------------------------------------------------
interface TopologyProps {
  onNavigate: (page: string) => void;
}

export const Topology: React.FC<TopologyProps> = ({ onNavigate }) => {
  // State for dialogs / drawers is declared here (before any
  // conditional returns) so hooks are called in the same order every render.
  const [traceOpen, setTraceOpen] = useState(false);
  const [bookmarkOpen, setBookmarkOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const [tourActive, setTourActive] = useState(false);
  const topologyTourSteps = getTourForPage('topology') ?? [];

  // Auto-fire the tour on first visit.
  useEffect(() => {
    if (topologyTourSteps.length > 0 && !isTourSeen('topology')) {
      setTourActive(true);
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const {
    data: switches,
    loading: switchesLoading,
    error: switchesError,
    refetch: refetchSwitches,
  } = usePolling<Switch[]>(switchApi.getAll, {
    interval: 10000,
    enabled: true,
  });

  const {
    data: neighbors,
    loading: neighborsLoading,
    error: neighborsError,
    refetch: refetchNeighbors,
  } = usePolling<Neighbor[]>(() => neighborApi.getAll(), {
    interval: 10000,
    enabled: true,
  });

  // Fetch alerts for the Errors heatmap.
  // Non-critical: failures don't block the topology from rendering.
  const { data: alerts } = usePolling<AppAlert[]>(() => alertApi.getAll(), {
    interval: 30000,
    enabled: true,
  });

  const loading = switchesLoading || neighborsLoading;

  const handleRefresh = () => {
    refetchSwitches();
    refetchNeighbors();
  };

  if (switchesError) {
    return (
      <Alert severity="error">
        Failed to load switches: {switchesError.message}
      </Alert>
    );
  }

  if (neighborsError) {
    return (
      <Alert severity="error">
        Failed to load neighbors: {neighborsError.message}
      </Alert>
    );
  }

  return (
    <Box>
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          mb: 2
        }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <Box>
            <Typography variant="h4" component="h1">
              Topology
            </Typography>
            <Typography variant="body2" sx={{
              color: "text.secondary"
            }}>
              LLDP/CDP network graph - click a switch to inspect
            </Typography>
          </Box>
          <PageSettingsLink
            target="settings"
            label="Open General Settings"
            size="small"
          />
        </Box>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <Box sx={{ display: 'flex', gap: 1, alignItems: 'center' }}>
            <Box sx={{ width: 12, height: 12, borderRadius: '50%', background: '#66bb6a' }} />
            <Typography variant="caption">Scanned &lt;1h</Typography>
            <Box sx={{ width: 12, height: 12, borderRadius: '50%', background: '#ffa726', ml: 1 }} />
            <Typography variant="caption">Scanned &lt;24h</Typography>
            <Box sx={{ width: 12, height: 12, borderRadius: '50%', background: '#ef5350', ml: 1 }} />
            <Typography variant="caption">Stale/Never</Typography>
          </Box>

          {/* Path trace button */}
          <Tooltip title="Trace L2 path between two switches">
            <span>
              <Button
                variant="outlined"
                size="small"
                startIcon={<TraceIcon />}
                onClick={() => setTraceOpen(true)}
                disabled={loading || (switches?.length ?? 0) < 2}
                sx={{ ml: 1 }}
              >
                Trace path
              </Button>
            </span>
          </Tooltip>

          {/* Export menu - passes live nodes/edges from the canvas.
              Nodes/edges are empty at this level because the ReactFlow state
              lives inside ReactFlowProvider; ExportMenu targets the DOM SVG
              directly for the SVG export and uses props for Mermaid. */}
          <ExportMenu
            nodes={[]}
            edges={[]}
          />

          {/* Bookmark drawer button */}
          <Tooltip title="Bookmarked views">
            <IconButton
              size="small"
              onClick={() => setBookmarkOpen(true)}
              aria-label="open bookmarks"
            >
              <BookmarkIcon />
            </IconButton>
          </Tooltip>

          <Tooltip title="Page help and tour">
            <IconButton
              size="small"
              onClick={() => setHelpOpen(true)}
              aria-label="Open Topology help"
            >
              <HelpIcon />
            </IconButton>
          </Tooltip>

          <Tooltip title="Reload switch and neighbor data">
            <span>
              <Button
                variant="contained"
                startIcon={<RefreshIcon />}
                onClick={handleRefresh}
                disabled={loading}
                sx={{ ml: 1 }}
              >
                Refresh
              </Button>
            </span>
          </Tooltip>
        </Box>
      </Box>
      <ReactFlowProvider>
        <TopologyInner
          switches={switches ?? []}
          neighbors={neighbors ?? []}
          alerts={alerts ?? []}
          loading={loading}
          onNavigate={onNavigate}
          traceOpen={traceOpen}
          onTraceClose={() => setTraceOpen(false)}
          bookmarkOpen={bookmarkOpen}
          onBookmarkClose={() => setBookmarkOpen(false)}
        />
      </ReactFlowProvider>
      {/* Context help drawer */}
      <ContextHelpDrawer
        open={helpOpen}
        page="topology"
        onClose={() => setHelpOpen(false)}
        onStartTour={() => setTourActive(true)}
        hasTour={topologyTourSteps.length > 0}
      />
      {/* Page tour */}
      {tourActive && topologyTourSteps.length > 0 && (
        <PageTour
          steps={topologyTourSteps}
          pageKey="topology"
          onClose={() => setTourActive(false)}
        />
      )}
    </Box>
  );
};
