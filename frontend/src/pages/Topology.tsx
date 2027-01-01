// Topology Page: LLDP/CDP network graph using react-flow
//
// Nodes = managed switches, laid out as a tree from the core switch down
// (components/topology/graph.ts). Positions survive the 10 s poll, so a
// dragged node stays where it was put; "Reset layout" restores the tree.
// External neighbor nodes = LLDP neighbors whose IP does not match any switch.
// Edges = neighbour relationships with port labels; bidirectional links are
// deduplicated to a single edge, whose width grows with the link count.
//
// Optional features (layered on top - base behaviour unchanged when
// no feature is active):
//   - SearchFilterBar: live text search + VLAN multi-select, encoded in URL hash.
//   - L2 PathTraceDialog: BFS path trace between two switches.
//   - Heatmap overlays: Utilisation / Errors / Last-seen / VLAN edge colouring.
//   - ExportMenu: SVG download + Mermaid clipboard copy (PNG deferred to 1.x).
//   - TopologyMiniMap: toggleable mini-map wrapper.
//   - BookmarkedViewsDrawer: localStorage view bookmarks.

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import ReactFlow, {
  Background,
  Controls,
  type Node,
  type NodeChange,
  type Edge,
  type EdgeTypes,
  type NodeTypes,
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
  useTheme,
} from '@mui/material';
import {
  AccountTree as LayoutIcon,
  Bookmark as BookmarkIcon,
  Close as CloseIcon,
  DeviceHub as TraceIcon,
  Refresh as RefreshIcon,
  // Book icon for the help panel; the "?" next to the title is the hint.
  MenuBookOutlined as HelpIcon,
} from '@mui/icons-material';
import { ContextHelpDrawer } from '../components/ContextHelpDrawer';
import { FeatureHint } from '../components/FeatureHint';
import { PageTour } from '../components/PageTour';
import { getTourForPage, isTourSeen } from '../hooks/usePageTours';
import { neighborApi, switchApi, alertApi } from '../services/api';
import { VlanHeatmapLegend } from '../components/VlanHeatmapLegend';
import { PageSettingsLink } from '../components/PageSettingsLink';
import { dominantVlan, switchHeatmapColor } from '../utils/vlanHeatmapUtils';
import { usePolling } from '../hooks/usePolling';
import { usePermissions } from '../hooks/usePermissions';
import { EmptyState } from '../components/EmptyState';
import type { AppAlert, Neighbor, Switch } from '../types';
import { formatDistanceToNow, differenceInDays } from 'date-fns';
import { edgeRamp, rampStrokeWidth, vlanColorFor, vlanPalette } from '../theme/dataviz';
import {
  FRESHNESS,
  buildGraph,
  chooseHandles,
  labelPositions,
  linkStrokeWidth,
  mergePositions,
  type PortEdgeData,
  type SwitchNodeData,
} from '../components/topology/graph';
import {
  ExternalNode,
  FreshnessLegend,
  PortEdge,
  SwitchNode,
} from '../components/topology/TopologyNodes';
import { useTopologyFilters } from '../hooks/useTopologyFilters';
import { SearchFilterBar } from '../components/topology/SearchFilterBar';
import { PathTraceDialog, type PathHop } from '../components/topology/PathTraceDialog';
import { HeatmapLegend, type HeatmapMode } from '../components/topology/HeatmapLegend';
import { ExportMenu } from '../components/topology/ExportMenu';
import { TopologyMiniMap } from '../components/topology/MiniMap';
import { BookmarkedViewsDrawer, type BookmarkEntry } from '../components/topology/BookmarkedViewsDrawer';

// ---------------------------------------------------------------------------
// Heatmap edge helpers
// ---------------------------------------------------------------------------

// STUB: utilisation is randomised until real interface metrics ship.
// Replace this with a real metrics API call when available.
function utilisationRatio(edgeId: string): number {
  // Deterministic pseudo-random per edge so re-renders don't flicker.
  let h = 0;
  for (let i = 0; i < edgeId.length; i++) h = (h * 31 + edgeId.charCodeAt(i)) >>> 0;
  return (h % 100) / 100; // 0..1
}

// Freshness of a link for the last-seen heatmap: 1 = today, 0 = 30 days or more.
function lastSeenRecency(lastSeen1: string | null, lastSeen2: string | null): number {
  const age = (ls: string | null): number => {
    if (!ls) return 30;
    return Math.min(differenceInDays(new Date(), new Date(ls)), 30);
  };
  return 1 - Math.max(age(lastSeen1), age(lastSeen2)) / 30;
}

// Palette slot per edge, in order of first use. The eight VLAN colours
// repeat after eight; the second round is dashed so it stays apart.
function vlanSlotFor(key: string, slotMap: Map<string, number>): number {
  if (!slotMap.has(key)) slotMap.set(key, slotMap.size);
  return slotMap.get(key)!;
}

// Node and edge components live in components/topology/TopologyNodes.tsx;
// the graph model and layout in components/topology/graph.ts.
const nodeTypes: NodeTypes = {
  switchNode: SwitchNode,
  externalNode: ExternalNode,
};

const edgeTypes: EdgeTypes = {
  portEdge: PortEdge,
};

// Space around the graph when the view fits it (first render, first links,
// Reset layout and the Fit view button). React Flow adds this fraction of
// the graph size, so the outer nodes keep clear of the zoom controls and
// the canvas edge.
const FIT_VIEW_PADDING = 0.25;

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
            <Typography variant="mono" component="div">{sw.ip_address}</Typography>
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
            }}>Model / Firmware</Typography>
            <Typography variant="body1" data-testid="topology-panel-firmware">
              {[sw.model, sw.version].filter(Boolean).join(', ') || 'Not read yet'}
            </Typography>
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
                    secondary={
                      `${n.local_port} -> ${n.neighbor_port ?? '?'} | ${n.neighbor_ip ?? 'no IP'}` +
                      (n.neighbor_software_version ? ` | ${n.neighbor_software_version}` : '')
                    }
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
  // The empty state offers Go to Switches only to users who can add one.
  const { can } = usePermissions();
  const theme = useTheme();
  const nm = theme.nm;
  const mode = theme.palette.mode;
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

  // Stable VLAN palette slot per edge (persists for this component's lifetime).
  const vlanSlotMap = useMemo(() => new Map<string, number>(), []);

  const [initialGraph] = useState(() => buildGraph(switches, neighbors));
  const [nodes, setNodes, onNodesChangeBase] = useNodesState(initialGraph.nodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState<PortEdgeData>(initialGraph.edges);

  // Nodes the user dragged. Only these keep their position across polls;
  // every other node follows the tree layout. Switches and neighbours come
  // from two separate polls: when the switches arrive first, the first
  // layout has no links (a flat grid row), and the tree must replace it
  // once the links arrive.
  const pinnedRef = useRef<Set<string>>(new Set());
  const hadLinksRef = useRef(initialGraph.edges.length > 0);
  const onNodesChange = useCallback(
    (changes: NodeChange[]) => {
      changes.forEach((c) => {
        if (c.type === 'position' && c.dragging) pinnedRef.current.add(c.id);
        else if (c.type === 'remove') pinnedRef.current.delete(c.id);
      });
      onNodesChangeBase(changes);
    },
    [onNodesChangeBase],
  );

  // Sync nodes/edges when data changes. The poll returns new arrays every
  // 10 s; a dragged node keeps its position, the others take their place
  // from the tree layout.
  useEffect(() => {
    const { nodes: n, edges: e } = buildGraph(switches, neighbors);
    setNodes((prev) => mergePositions(prev, n, pinnedRef.current));
    setEdges(e);
    // The first links turn the grid into a tree: fit the new shape once.
    if (!hadLinksRef.current && e.length > 0) {
      hadLinksRef.current = true;
      if (pinnedRef.current.size === 0) {
        window.requestAnimationFrame(() => fitView({ padding: FIT_VIEW_PADDING, duration: 300 }));
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [switches, neighbors]);

  // Put every node back on the tree layout (undoes manual drags).
  const handleResetLayout = useCallback(() => {
    pinnedRef.current.clear();
    const { nodes: n } = buildGraph(switches, neighbors);
    setNodes((prev) => {
      const selected = new Set(prev.filter((p) => p.selected).map((p) => p.id));
      return n.map((node) => (selected.has(node.id) ? { ...node, selected: true } : node));
    });
    window.requestAnimationFrame(() => fitView({ padding: FIT_VIEW_PADDING, duration: 300 }));
  }, [switches, neighbors, setNodes, fitView]);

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

  // Build a map from switch id -> heatmap fill and dominant VLAN for O(1)
  // lookup below. The fill is a navy ramp step; the VLAN id and share are
  // written on the node, so the fill is not the only cue.
  const switchHeatmapMap = useMemo(() => {
    const m = new Map<number, { fill: string; vlan?: string; density?: number }>();
    if (!vlanHeatmapOn) return m;
    switches.forEach((sw) => {
      const dom = dominantVlan(sw.vlan_device_counts);
      m.set(sw.id, {
        fill: switchHeatmapColor(sw.vlan_device_counts, mode),
        vlan: dom?.vlan,
        density: dom?.density,
      });
    });
    return m;
  }, [vlanHeatmapOn, switches, mode]);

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

      // VLAN heatmap fill and label for switch nodes.
      let heat: Partial<SwitchNodeData> = {};
      if (vlanHeatmapOn && node.type === 'switchNode') {
        const swId = parseInt(node.id.replace('sw-', ''), 10);
        const h = switchHeatmapMap.get(swId);
        if (h) {
          heat = { heatmapColor: h.fill };
          if (h.vlan !== undefined) {
            heat.heatmapVlan = h.vlan;
            heat.heatmapVlanColor = vlanColorFor(h.vlan, mode);
            heat.heatmapDensity = h.density;
          }
        }
      }

      return {
        ...node,
        data: {
          ...node.data,
          highlighted,
          dimmed,
          onPath,
          ...heat,
        },
      };
    });
  }, [nodes, matchedNodeIds, hasActiveFilter, pathNodeIds, tracedPath, vlanHeatmapOn, switchHeatmapMap, mode]);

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

  // ---------------------------------------------------------------------------
  // Edge routing: facing node sides and staggered label positions, from the
  // nodes' current positions (so a drag re-routes the edges too).
  // ---------------------------------------------------------------------------
  const routedEdges = useMemo<Edge<PortEdgeData>[]>(() => {
    const nodeById = new Map(nodes.map((n) => [n.id, n]));
    const labelT = labelPositions(edges, nodeById);
    return edges.flatMap((edge) => {
      const s = nodeById.get(edge.source);
      const t = nodeById.get(edge.target);
      if (!s || !t) return [];
      const linkCount = edge.data?.linkCount ?? 1;
      return [
        {
          ...edge,
          ...chooseHandles(s, t),
          data: { ...(edge.data as PortEdgeData), labelT: labelT.get(edge.id) ?? 0.5 },
          style: { stroke: nm.diagramLinkStrong, strokeWidth: linkStrokeWidth(linkCount) },
        },
      ];
    });
  }, [edges, nodes, nm]);

  const edgesWithHeatmap = useMemo<Edge<PortEdgeData>[]>(() => {
    if (heatmapMode === 'none') return routedEdges;

    return routedEdges.map((edge) => {
      let stroke = nm.diagramLinkStrong;
      let strokeWidth = 2;
      let dash = '';

      switch (heatmapMode) {
        case 'utilisation': {
          // STUB: random until real interface utilisation metrics ship.
          // Navy ramp, and the line gets thicker with load.
          const ratio = utilisationRatio(edge.id);
          stroke = edgeRamp(mode, ratio);
          strokeWidth = rampStrokeWidth(ratio);
          break;
        }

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
          // Status colours mean status; the alert line is also dashed and thicker.
          stroke = hasAlert ? nm.down : nm.ok;
          strokeWidth = hasAlert ? 3 : 1.5;
          dash = hasAlert ? '6 4' : '';
          break;
        }

        case 'last-seen': {
          const srcSw = edge.source.startsWith('sw-')
            ? switchById.get(parseInt(edge.source.slice(3), 10))
            : null;
          const tgtSw = edge.target.startsWith('sw-')
            ? switchById.get(parseInt(edge.target.slice(3), 10))
            : null;
          // Recent links are dark navy and thick; old links fade and thin out.
          const recency = lastSeenRecency(srcSw?.last_scan ?? null, tgtSw?.last_scan ?? null);
          stroke = edgeRamp(mode, recency);
          strokeWidth = rampStrokeWidth(recency);
          break;
        }

        case 'vlan': {
          // Use the edge id as a stable key for the palette slot.
          const slot = vlanSlotFor(edge.id, vlanSlotMap);
          const palette = vlanPalette(mode);
          stroke = palette[slot % palette.length];
          strokeWidth = 2.5;
          dash = slot >= palette.length ? '6 3' : '';
          break;
        }
      }

      return {
        ...edge,
        data: { ...(edge.data as PortEdgeData), dash },
        style: { ...edge.style, stroke, strokeWidth },
      };
    });
  }, [routedEdges, heatmapMode, switchIdsWithAlerts, switchById, vlanSlotMap, mode, nm]);

  // ---------------------------------------------------------------------------
  // Path trace edges: thicken + accent edges on the traced path. No
  // animated flow (style language: nothing moves on its own).
  // ---------------------------------------------------------------------------
  const edgesWithPathHighlight = useMemo<Edge<PortEdgeData>[]>(() => {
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
          style: { ...e.style, stroke: nm.accent, strokeWidth: 3.5 },
          animated: false,
        };
      }
      // Fade non-path edges when a trace is active.
      return {
        ...e,
        style: { ...e.style, opacity: 0.15 },
      };
    });
  }, [edgesWithHeatmap, tracedPath, nm]);

  // Edge colour per link label for the HeatmapLegend in VLAN mode.
  const legendVlanColors = useMemo(() => {
    if (heatmapMode !== 'vlan') return undefined;
    const m = new Map<string, { color: string; dash: string }>();
    edgesWithHeatmap.forEach((e) => {
      if (!vlanSlotMap.has(e.id)) return;
      m.set(String(e.label || e.id), {
        color: String(e.style?.stroke ?? ''),
        dash: e.data?.dash ?? '',
      });
    });
    return m;
  }, [heatmapMode, edgesWithHeatmap, vlanSlotMap]);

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
    fitView({ padding: FIT_VIEW_PADDING, duration: 400 });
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
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: '60vh' }}>
        <EmptyState
          drawing="topology"
          title="No switches configured"
          description={
            can('switches:write')
              ? 'Add a switch, run a scan, and the map draws it with its LLDP/CDP neighbors.'
              : 'Ask an administrator to add a switch. The map draws it after the next scan.'
          }
          action={
            can('switches:write')
              ? { label: 'Go to Switches', onClick: () => onNavigate('switches') }
              : undefined
          }
        />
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
      {/* VLAN heatmap toggle + layout reset */}
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1, flexWrap: 'wrap' }}>
        <Tooltip title="Put every node back on the tree layout">
          <Button size="small" variant="text" startIcon={<LayoutIcon />} onClick={handleResetLayout}>
            Reset layout
          </Button>
        </Tooltip>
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
      <Box
        sx={{
          // The toolbar, legend and filters above take about 330 px at
          // 1600 x 1000; 290 px pushed the bottom edge (and the zoom
          // controls) below the window.
          height: 'calc(100vh - 340px)',
          minHeight: 420,
          width: '100%',
          position: 'relative',
          background: nm.surface,
          border: `1px solid ${nm.border}`,
          borderRadius: `${nm.radius.card}px`,
          overflow: 'hidden',
          // React Flow's zoom controls ship white; give them the theme.
          '& .react-flow__controls': { boxShadow: 'none', border: `1px solid ${nm.border}`, borderRadius: '8px', overflow: 'hidden' },
          '& .react-flow__controls-button': {
            background: nm.surfaceRaised,
            borderBottom: `1px solid ${nm.border}`,
            color: nm.text,
            fill: nm.text,
            '&:hover': { background: nm.surfaceBand },
            '& svg': { fill: 'currentColor' },
          },
        }}
      >
        <ReactFlow
          nodes={nodesWithOverlays}
          edges={edgesWithPathHighlight}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onNodeClick={onNodeClick}
          nodeTypes={nodeTypes}
          edgeTypes={edgeTypes}
          fitView
          fitViewOptions={{ padding: FIT_VIEW_PADDING }}
          minZoom={0.2}
          maxZoom={2}
          deleteKeyCode={null}
          nodesConnectable={false}
        >
          <Background color={nm.diagramLink} gap={20} />
          <Controls onFitView={handleFitView} showInteractive={false} />
          <TopologyMiniMap
            nodeColor={(node) => {
              if (node.type === 'switchNode') {
                return nm[FRESHNESS[(node.data as SwitchNodeData).freshness ?? 'never'].tone];
              }
              return nm.diagramNode;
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
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
              <Typography variant="h4" component="h1">
                Topology
              </Typography>
              <FeatureHint hint="topology" />
            </Box>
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
      {/* Freshness legend: ring style + icon + words, never colour alone. */}
      <Box sx={{ mb: 1.5 }}>
        <FreshnessLegend />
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
