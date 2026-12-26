// Topology graph model: pure functions, no React and no react-flow runtime.
//
// - buildGraph: switches + LLDP/CDP neighbours -> react-flow nodes and edges,
//   with a layered tree layout.
// - layoutTree: the layout itself. The core switch (by name, then by number
//   of switch links) is the root of each connected group; its neighbours sit
//   one level below, and so on. External neighbours hang under the switch
//   that sees them. Switches with no link go in a grid under the trees.
// - mergePositions: keeps the positions of nodes that already exist, so a
//   poll does not undo a drag. Only new nodes take a layout position.
// - chooseHandles / labelPositions: pick the node sides an edge uses and
//   where its label sits, from the current node positions.
// - freshnessOf: scan age bucket, shown on a node as ring style + icon.

import type { Edge, Node, XYPosition } from 'reactflow';
import { differenceInDays, differenceInHours } from 'date-fns';
import type { Neighbor, Switch } from '../../types';

// ---------------------------------------------------------------------------
// Freshness
// ---------------------------------------------------------------------------

export type Freshness = 'fresh' | 'aging' | 'stale' | 'never';

export interface FreshnessInfo {
  /** Ring line style: the second cue next to the colour. */
  ring: 'solid' | 'dashed' | 'dotted';
  /** Status token that colours the ring. */
  tone: 'ok' | 'warn' | 'down';
  /** Words for the legend, the tooltip and screen readers. */
  label: string;
}

export const FRESHNESS: Record<Freshness, FreshnessInfo> = {
  fresh: { ring: 'solid', tone: 'ok', label: 'Scanned less than 1 hour ago' },
  aging: { ring: 'dashed', tone: 'warn', label: 'Scanned 1 to 24 hours ago' },
  stale: { ring: 'dotted', tone: 'down', label: 'Last scan more than 24 hours ago' },
  never: { ring: 'dotted', tone: 'down', label: 'Never scanned' },
};

export function freshnessOf(lastScan: string | null | undefined, now: Date = new Date()): Freshness {
  if (!lastScan) return 'never';
  const scannedAt = new Date(lastScan);
  if (Number.isNaN(scannedAt.getTime())) return 'never';
  if (differenceInHours(now, scannedAt) < 1) return 'fresh';
  if (differenceInDays(now, scannedAt) < 1) return 'aging';
  return 'stale';
}

// ---------------------------------------------------------------------------
// Port names on edge labels
// ---------------------------------------------------------------------------

// Long interface names take most of a label. Cisco-style short forms keep
// the label narrow; the full text stays in the edge's title.
const PORT_ABBREVIATIONS: Array<[RegExp, string]> = [
  [/^HundredGig(abit)?E(thernet)?/i, 'Hu'],
  [/^FortyGig(abit)?E(thernet)?/i, 'Fo'],
  [/^TwentyFiveGig(abit)?E(thernet)?/i, 'Twe'],
  [/^TenGig(abit)?E(thernet)?/i, 'Te'],
  [/^GigabitEthernet/i, 'Gi'],
  [/^FastEthernet/i, 'Fa'],
  [/^Port-channel/i, 'Po'],
  [/^Ethernet/i, 'Eth'],
];

export function shortPortName(port: string | null | undefined): string {
  if (!port) return '';
  const trimmed = port.trim();
  for (const [re, short] of PORT_ABBREVIATIONS) {
    if (re.test(trimmed)) return trimmed.replace(re, short);
  }
  return trimmed;
}

// ---------------------------------------------------------------------------
// Graph builder
// ---------------------------------------------------------------------------

export type GraphSwitch = Pick<Switch, 'id' | 'name' | 'ip_address' | 'device_type' | 'last_scan'> &
  Partial<Pick<Switch, 'vlan_device_counts' | 'model' | 'version'>>;
export type GraphNeighbor = Pick<
  Neighbor,
  'switch_id' | 'local_port' | 'neighbor_device' | 'neighbor_port' | 'neighbor_ip'
> &
  Partial<Pick<Neighbor, 'neighbor_platform' | 'neighbor_software_version'>>;

/** "model, firmware" for a node tooltip; empty when neither is known. */
export function firmwareLabel(model?: string | null, version?: string | null): string {
  return [model, version].filter(Boolean).join(', ');
}

export interface SwitchNodeData {
  label: string;
  vendor: string;
  /** Model and firmware from the last scan, shown in the node tooltip. */
  firmware?: string;
  ip: string;
  lastScan: string | null;
  freshness: Freshness;
  /** When defined, the VLAN heatmap fill replaces the paper background. */
  heatmapColor?: string;
  /** Dominant VLAN id and its share, shown while the VLAN heatmap is on. */
  heatmapVlan?: string;
  heatmapVlanColor?: string;
  heatmapDensity?: number;
  dimmed?: boolean;
  highlighted?: boolean;
  onPath?: boolean;
}

export interface ExternalNodeData {
  label: string;
  /** Platform and software version the neighbor advertises (node tooltip). */
  firmware?: string;
  dimmed?: boolean;
  onPath?: boolean;
}

export interface PortEdgeData {
  /** Short local port name (on the source node). */
  localPort: string;
  /** Short neighbour port name (on the target node). */
  remotePort: string;
  /** Distinct physical links between the two nodes (LAG members, parallel links). */
  linkCount: number;
  /** Where the label sits along the edge, 0 = source end, 1 = target end. */
  labelT?: number;
  /** Line dash pattern, for heatmaps that need a second cue. */
  dash?: string;
}

export interface GraphData {
  nodes: Node[];
  edges: Edge<PortEdgeData>[];
}

/** Rendered sizes the layout assumes before react-flow has measured a node. */
export const NODE_SIZE = {
  switchNode: { width: 200, height: 84 },
  externalNode: { width: 160, height: 36 },
} as const;

function sizeOf(node: Pick<Node, 'type' | 'width' | 'height'>): { width: number; height: number } {
  const fallback = node.type === 'externalNode' ? NODE_SIZE.externalNode : NODE_SIZE.switchNode;
  return { width: node.width ?? fallback.width, height: node.height ?? fallback.height };
}

/** Stroke width for a link: 1.5 px for one link, +1 px per extra link, at most 4.5 px. */
export function linkStrokeWidth(linkCount: number): number {
  return 1.5 + Math.min(Math.max(linkCount, 1) - 1, 3);
}

export function buildGraph(switches: GraphSwitch[], neighbors: GraphNeighbor[], now: Date = new Date()): GraphData {
  const switchByIp = new Map<string, number>();
  switches.forEach((sw) => switchByIp.set(sw.ip_address, sw.id));
  const knownSwitchIds = new Set(switches.map((sw) => sw.id));

  const externalNodeMap = new Map<string, { label: string; key: string; firmware: string }>();
  const getExternalKey = (n: GraphNeighbor): string => `ext:${n.neighbor_device ?? ''}:${n.neighbor_ip ?? ''}`;

  // One edge per node pair (A-B and B-A are the same edge). Each edge counts
  // the distinct physical links it stands for; both ends of one link report
  // it, so a link is keyed by its two (node, port) ends.
  const edgeByKey = new Map<string, Edge<PortEdgeData> & { links: Set<string> }>();

  neighbors.forEach((n) => {
    if (!knownSwitchIds.has(n.switch_id)) return;
    const sourceNodeId = `sw-${n.switch_id}`;
    const neighborSwitchId = n.neighbor_ip ? switchByIp.get(n.neighbor_ip) : undefined;

    let targetNodeId: string;
    if (neighborSwitchId !== undefined) {
      targetNodeId = `sw-${neighborSwitchId}`;
    } else {
      const extKey = getExternalKey(n);
      if (!externalNodeMap.has(extKey)) {
        externalNodeMap.set(extKey, {
          label: n.neighbor_device ?? n.neighbor_ip ?? 'Unknown',
          key: extKey,
          firmware: firmwareLabel(n.neighbor_platform, n.neighbor_software_version),
        });
      }
      targetNodeId = `ext-${extKey}`;
    }
    // A switch that lists itself (a loopback LLDP entry) is not a link.
    if (targetNodeId === sourceNodeId) return;

    const [a, b] = [sourceNodeId, targetNodeId].sort();
    const edgeKey = `${a}|${b}`;
    const linkKey = [`${sourceNodeId}:${n.local_port ?? ''}`, `${targetNodeId}:${n.neighbor_port ?? ''}`]
      .sort()
      .join('~');

    const existing = edgeByKey.get(edgeKey);
    if (existing) {
      existing.links.add(linkKey);
      return;
    }
    const label =
      n.local_port && n.neighbor_port ? `${n.local_port} -> ${n.neighbor_port}` : (n.local_port ?? '');
    edgeByKey.set(edgeKey, {
      id: `edge-${edgeKey}`,
      source: sourceNodeId,
      target: targetNodeId,
      type: 'portEdge',
      label,
      data: {
        localPort: shortPortName(n.local_port),
        remotePort: shortPortName(n.neighbor_port),
        linkCount: 1,
      },
      animated: false,
      links: new Set([linkKey]),
    });
  });

  const edges: Edge<PortEdgeData>[] = Array.from(edgeByKey.values()).map(({ links, ...edge }) => {
    const linkCount = links.size;
    return {
      ...edge,
      label: linkCount > 1 ? `${edge.label} (+${linkCount - 1})` : edge.label,
      data: { ...(edge.data as PortEdgeData), linkCount },
    };
  });

  const nodes: Node[] = [];
  switches.forEach((sw) => {
    const data: SwitchNodeData = {
      label: sw.name,
      vendor: sw.device_type ?? '',
      firmware: firmwareLabel(sw.model, sw.version) || undefined,
      ip: sw.ip_address,
      lastScan: sw.last_scan,
      freshness: freshnessOf(sw.last_scan, now),
    };
    nodes.push({ id: `sw-${sw.id}`, type: 'switchNode', position: { x: 0, y: 0 }, data });
  });
  externalNodeMap.forEach((ext) => {
    const data: ExternalNodeData = { label: ext.label, firmware: ext.firmware || undefined };
    nodes.push({ id: `ext-${ext.key}`, type: 'externalNode', position: { x: 0, y: 0 }, data });
  });

  const layout = layoutTree(nodes, edges);
  nodes.forEach((node) => {
    const placed = layout.get(node.id);
    if (placed) node.position = { x: placed.x, y: placed.y };
  });

  return { nodes, edges };
}

// ---------------------------------------------------------------------------
// Layered tree layout
// ---------------------------------------------------------------------------

export interface LayoutPosition extends XYPosition {
  /** Tree depth: 0 for a root (core), 1 for its neighbours, and so on. -1 for an unlinked switch. */
  level: number;
}

const LAYOUT = {
  origin: { x: 40, y: 40 },
  gapX: 40,
  levelGap: 170,
  componentGap: 120,
  unlinkedCols: 6,
};

const CORE_NAME = /core|spine/i;

const compareText = (a: string, b: string) =>
  a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });

// By name, then by node id, so two nodes with the same name still sort the
// same way whatever order the API returned them in.
const byName = (names: Map<string, string>) => (a: string, b: string) =>
  compareText(names.get(a) ?? a, names.get(b) ?? b) || compareText(a, b) || (a < b ? -1 : a > b ? 1 : 0);

export function layoutTree(
  nodes: Array<Pick<Node, 'id' | 'type' | 'data' | 'width' | 'height'>>,
  edges: Array<Pick<Edge, 'source' | 'target'>>,
): Map<string, LayoutPosition> {
  // The result depends only on the nodes and links, never on the order of
  // the input arrays: every tie is broken by name, then by node id.
  const result = new Map<string, LayoutPosition>();
  const names = new Map(nodes.map((n) => [n.id, String((n.data as { label?: string })?.label ?? n.id)]));
  const nameOrder = byName(names);
  const isSwitch = new Map(nodes.map((n) => [n.id, n.type !== 'externalNode']));
  const width = new Map(nodes.map((n) => [n.id, sizeOf(n).width]));

  const adj = new Map<string, Set<string>>();
  nodes.forEach((n) => adj.set(n.id, new Set()));
  edges.forEach((e) => {
    if (!adj.has(e.source) || !adj.has(e.target)) return;
    adj.get(e.source)!.add(e.target);
    adj.get(e.target)!.add(e.source);
  });
  const switchDegree = (id: string) => Array.from(adj.get(id) ?? []).filter((x) => isSwitch.get(x)).length;

  const switchIds = nodes
    .filter((n) => isSwitch.get(n.id))
    .map((n) => n.id)
    .sort(nameOrder);
  const seen = new Set<string>();
  const trees: Array<{ root: string; children: Map<string, string[]>; level: Map<string, number> }> = [];
  const unlinked: string[] = [];

  for (const start of switchIds) {
    if (seen.has(start)) continue;
    // Collect the connected group of switches.
    const group: string[] = [];
    const stack = [start];
    seen.add(start);
    while (stack.length) {
      const id = stack.pop()!;
      group.push(id);
      for (const nb of adj.get(id) ?? []) {
        if (isSwitch.get(nb) && !seen.has(nb)) {
          seen.add(nb);
          stack.push(nb);
        }
      }
    }
    const hasExternal = group.some((id) => Array.from(adj.get(id) ?? []).some((x) => !isSwitch.get(x)));
    if (group.length === 1 && !hasExternal) {
      unlinked.push(start);
      continue;
    }
    // Root: a switch named core or spine first, then the most switch links,
    // then the name (and id). Not the input order: the API may return the
    // same switches in another order on the next poll.
    const root = [...group].sort((a, b) => {
      const ca = CORE_NAME.test(names.get(a) ?? '') ? 1 : 0;
      const cb = CORE_NAME.test(names.get(b) ?? '') ? 1 : 0;
      if (ca !== cb) return cb - ca;
      const da = switchDegree(a);
      const db = switchDegree(b);
      if (da !== db) return db - da;
      return nameOrder(a, b);
    })[0];

    // Breadth-first spanning tree over the switches.
    const level = new Map<string, number>([[root, 0]]);
    const children = new Map<string, string[]>();
    const queue = [root];
    while (queue.length) {
      const id = queue.shift()!;
      const next = Array.from(adj.get(id) ?? [])
        .filter((x) => isSwitch.get(x) && !level.has(x))
        .sort(nameOrder);
      next.forEach((x) => level.set(x, (level.get(id) ?? 0) + 1));
      children.set(id, next);
      queue.push(...next);
    }
    trees.push({ root, children, level });
  }
  // Groups left to right by root name.
  trees.sort((x, y) => nameOrder(x.root, y.root));
  unlinked.sort(nameOrder);

  // Attach each external node to one parent switch (the shallowest one).
  const externalParent = new Map<string, { tree: number; parent: string }>();
  nodes
    .filter((n) => !isSwitch.get(n.id))
    .forEach((n) => {
      const candidates: Array<{ tree: number; parent: string; level: number }> = [];
      for (const sw of adj.get(n.id) ?? []) {
        trees.forEach((t, ti) => {
          const lv = t.level.get(sw);
          if (lv !== undefined) candidates.push({ tree: ti, parent: sw, level: lv });
        });
      }
      candidates.sort((x, y) => x.level - y.level || nameOrder(x.parent, y.parent));
      if (candidates.length > 0) {
        externalParent.set(n.id, { tree: candidates[0].tree, parent: candidates[0].parent });
      }
    });
  externalParent.forEach(({ tree, parent }, extId) => {
    const t = trees[tree];
    t.children.set(parent, [...(t.children.get(parent) ?? []), extId]);
    t.level.set(extId, (t.level.get(parent) ?? 0) + 1);
  });
  // Externals after switches under a parent, each part sorted by name.
  trees.forEach((t) => {
    t.children.forEach((kids, parent) => {
      const sw = kids.filter((k) => isSwitch.get(k));
      const ext = kids.filter((k) => !isSwitch.get(k)).sort(nameOrder);
      t.children.set(parent, [...sw, ...ext]);
    });
  });

  // Tidy placement: a subtree is as wide as its children together, and a
  // parent is centred over its children.
  let cursorX = LAYOUT.origin.x;
  let maxLevel = 0;
  trees.forEach((t) => {
    const span = new Map<string, number>();
    const spanOf = (id: string): number => {
      const kids = t.children.get(id) ?? [];
      const own = width.get(id) ?? NODE_SIZE.switchNode.width;
      const kidsSpan = kids.reduce((sum, k) => sum + spanOf(k), 0) + LAYOUT.gapX * Math.max(kids.length - 1, 0);
      const s = Math.max(own, kidsSpan);
      span.set(id, s);
      return s;
    };
    const total = spanOf(t.root);
    const place = (id: string, left: number) => {
      const s = span.get(id) ?? 0;
      const lv = t.level.get(id) ?? 0;
      maxLevel = Math.max(maxLevel, lv);
      const w = width.get(id) ?? NODE_SIZE.switchNode.width;
      result.set(id, {
        x: Math.round(left + s / 2 - w / 2),
        y: LAYOUT.origin.y + lv * LAYOUT.levelGap,
        level: lv,
      });
      const kids = t.children.get(id) ?? [];
      const kidsSpan = kids.reduce((sum, k) => sum + (span.get(k) ?? 0), 0) + LAYOUT.gapX * Math.max(kids.length - 1, 0);
      let x = left + (s - kidsSpan) / 2;
      kids.forEach((k) => {
        place(k, x);
        x += (span.get(k) ?? 0) + LAYOUT.gapX;
      });
    };
    place(t.root, cursorX);
    cursorX += total + LAYOUT.componentGap;
  });

  // Switches with no link: a grid under the trees.
  const gridTop = trees.length > 0 ? LAYOUT.origin.y + (maxLevel + 1) * LAYOUT.levelGap : LAYOUT.origin.y;
  const cellW = NODE_SIZE.switchNode.width + LAYOUT.gapX;
  unlinked.forEach((id, i) => {
    result.set(id, {
      x: LAYOUT.origin.x + (i % LAYOUT.unlinkedCols) * cellW,
      y: gridTop + Math.floor(i / LAYOUT.unlinkedCols) * LAYOUT.levelGap,
      level: -1,
    });
  });

  return result;
}

// ---------------------------------------------------------------------------
// Keep positions across polls
// ---------------------------------------------------------------------------

interface Box {
  x: number;
  y: number;
  w: number;
  h: number;
}

function overlaps(a: Box, b: Box, margin = 16): boolean {
  return a.x < b.x + b.w + margin && b.x < a.x + a.w + margin && a.y < b.y + b.h + margin && b.y < a.y + a.h + margin;
}

/**
 * Merge a freshly built graph into the nodes on screen. A node that is
 * already there keeps its selection and its measured size.
 *
 * Without `pinned`, every node that is already there keeps its position.
 * With `pinned` (the ids of the nodes the user dragged), only those keep
 * their position; every other node takes its new layout position. So when
 * the links arrive after the switches (two separate polls), the map turns
 * from the "no links" grid into the tree instead of staying a flat row.
 *
 * A node that takes a layout position is moved right until it does not
 * cover a node already placed.
 */
export function mergePositions(prev: Node[], next: Node[], pinned?: ReadonlySet<string>): Node[] {
  const prevById = new Map(prev.map((n) => [n.id, n]));
  const keepsPosition = (id: string) => prevById.has(id) && (!pinned || pinned.has(id));
  const placed: Box[] = [];
  const merged = next.map((n) => {
    const old = prevById.get(n.id);
    if (!old) return n;
    const keep: Node = keepsPosition(n.id)
      ? { ...n, position: old.position, selected: old.selected }
      : { ...n, selected: old.selected };
    if (old.width != null) keep.width = old.width;
    if (old.height != null) keep.height = old.height;
    if (keepsPosition(n.id)) {
      const { width: w, height: h } = sizeOf(keep);
      placed.push({ x: old.position.x, y: old.position.y, w, h });
    }
    return keep;
  });
  return merged.map((n) => {
    if (keepsPosition(n.id)) return n;
    const { width: w, height: h } = sizeOf(n);
    const box = { x: n.position.x, y: n.position.y, w, h };
    for (let i = 0; i < 200 && placed.some((p) => overlaps(box, p)); i++) {
      box.x += w + LAYOUT.gapX;
    }
    const moved = box.x !== n.position.x;
    // With `pinned`, the nodes that take a layout position come from one
    // layout and do not cover each other; only a moved one is a new obstacle.
    if (!pinned || moved) placed.push(box);
    return moved ? { ...n, position: { x: box.x, y: box.y } } : n;
  });
}

// ---------------------------------------------------------------------------
// Edge routing: which side of each node an edge uses
// ---------------------------------------------------------------------------

export type HandleSide = 'top' | 'bottom' | 'left' | 'right';

type Placed = Pick<Node, 'type' | 'position' | 'width' | 'height'> & { positionAbsolute?: XYPosition };

function centreOf(n: Placed): { cx: number; cy: number; w: number; h: number } {
  const { width: w, height: h } = sizeOf(n);
  const p = n.positionAbsolute ?? n.position;
  return { cx: p.x + w / 2, cy: p.y + h / 2, w, h };
}

/**
 * Pick the facing sides of two nodes: bottom to top (or top to bottom) when
 * one node is clearly above the other, otherwise left to right. An edge
 * then never leaves a node on the far side and loops back around it.
 */
export function chooseHandles(source: Placed, target: Placed): { sourceHandle: string; targetHandle: string } {
  const a = centreOf(source);
  const b = centreOf(target);
  const dx = b.cx - a.cx;
  const dy = b.cy - a.cy;
  const verticalGap = Math.abs(dy) - (a.h + b.h) / 2;
  let s: HandleSide;
  let t: HandleSide;
  if (verticalGap > 12) {
    [s, t] = dy > 0 ? ['bottom', 'top'] : ['top', 'bottom'];
  } else {
    [s, t] = dx >= 0 ? ['right', 'left'] : ['left', 'right'];
  }
  return { sourceHandle: `s-${s}`, targetHandle: `t-${t}` };
}

/**
 * Label position along each edge (0 = source end, 1 = target end). Edges
 * that share an upper (or left) node are sorted by where their other end
 * is; neighbours in that order alternate between two distances, so sibling
 * labels are staggered instead of side by side on one line.
 */
export function labelPositions(
  edges: Array<Pick<Edge, 'id' | 'source' | 'target'>>,
  nodeById: Map<string, Placed>,
): Map<string, number> {
  const out = new Map<string, number>();
  const groups = new Map<string, Array<{ id: string; sourceIsHub: boolean; key: number }>>();
  edges.forEach((e) => {
    const s = nodeById.get(e.source);
    const t = nodeById.get(e.target);
    if (!s || !t) return;
    const a = centreOf(s);
    const b = centreOf(t);
    const vertical = Math.abs(b.cy - a.cy) - (a.h + b.h) / 2 > 12;
    const sourceIsHub = vertical ? a.cy <= b.cy : a.cx <= b.cx;
    const hub = sourceIsHub ? e.source : e.target;
    const other = sourceIsHub ? b : a;
    const list = groups.get(hub) ?? [];
    list.push({ id: e.id, sourceIsHub, key: vertical ? other.cx : other.cy });
    groups.set(hub, list);
  });
  groups.forEach((list) => {
    list.sort((x, y) => x.key - y.key);
    list.forEach((item, i) => {
      // Distance from the hub end: alone in the middle, else 0.6 / 0.8.
      const fromHub = list.length === 1 ? 0.5 : i % 2 === 0 ? 0.6 : 0.8;
      out.set(item.id, item.sourceIsHub ? fromHub : 1 - fromHub);
    });
  });
  return out;
}
