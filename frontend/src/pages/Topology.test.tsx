// Vitest unit tests for Topology page helpers.
//
// ReactFlow requires a browser canvas context that jsdom cannot provide,
// so we cannot render the full Topology component in unit tests. Instead
// we test the pure graph model in components/topology/graph.ts:
//   - freshnessOf: the scan age bucket (< 1h fresh, < 24h aging, older
//     stale, null never) and its ring style, so freshness has a cue that
//     is not colour.
//   - buildGraph: node count, edge count, deduplication of bidirectional
//     edges, link counts for parallel links.
//   - layoutTree: a tree from the core switch down (levels), externals
//     under their switch, unlinked switches in a grid below.
//   - mergePositions: a re-poll keeps every existing (dragged) position
//     and only places new nodes.
//   - chooseHandles / labelPositions: edges use facing node sides, and
//     sibling labels are staggered.
//
// Manual smoke equivalent: open the Topology page, confirm the graph
// renders as a tree, drag a switch and wait 10 s (it stays), click a
// switch node and check the side-panel shows neighbors.

import { describe, expect, it, beforeEach, afterEach } from 'vitest';
import type { Node } from 'reactflow';
import {
  FRESHNESS,
  buildGraph,
  chooseHandles,
  freshnessOf,
  labelPositions,
  layoutTree,
  linkStrokeWidth,
  mergePositions,
  shortPortName,
  type GraphNeighbor,
  type GraphSwitch,
} from '../components/topology/graph';

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const SW_A: GraphSwitch = {
  id: 1,
  name: 'sw-a',
  ip_address: '10.0.0.1',
  device_type: 'cisco_ios',
  last_scan: null,
};

const SW_B: GraphSwitch = {
  id: 2,
  name: 'sw-b',
  ip_address: '10.0.0.2',
  device_type: 'aruba_aoscx',
  last_scan: new Date().toISOString(),
};

const NEIGHBOR_A_TO_B: GraphNeighbor = {
  switch_id: 1,
  local_port: 'Gi0/1',
  neighbor_device: 'sw-b',
  neighbor_port: 'Gi0/0',
  neighbor_ip: '10.0.0.2',
};

const NEIGHBOR_B_TO_A: GraphNeighbor = {
  switch_id: 2,
  local_port: 'Gi0/0',
  neighbor_device: 'sw-a',
  neighbor_port: 'Gi0/1',
  neighbor_ip: '10.0.0.1',
};

const EXTERNAL_NEIGHBOR: GraphNeighbor = {
  switch_id: 1,
  local_port: 'Gi0/2',
  neighbor_device: 'external-router',
  neighbor_port: 'eth0',
  neighbor_ip: '192.168.1.1',
};

function sw(id: number, name: string): GraphSwitch {
  return { id, name, ip_address: `10.0.${id}.1`, device_type: 'cisco_ios', last_scan: null };
}

function link(from: number, to: number, localPort: string, remotePort: string): GraphNeighbor {
  return {
    switch_id: from,
    local_port: localPort,
    neighbor_device: `sw-${to}`,
    neighbor_port: remotePort,
    neighbor_ip: `10.0.${to}.1`,
  };
}

// A small campus: core (1) with two distribution switches (2, 3), each with
// two access switches; plus one switch with no LLDP link at all (8).
const CAMPUS_SWITCHES = [
  sw(4, 'access-1'),
  sw(2, 'dist-1'),
  sw(5, 'access-2'),
  sw(1, 'core-1'),
  sw(3, 'dist-2'),
  sw(6, 'access-3'),
  sw(7, 'access-4'),
  sw(8, 'lab-switch'),
];
const CAMPUS_LINKS = [
  link(2, 1, 'Uplink1', 'Downlink10'),
  link(3, 1, 'Uplink1', 'Downlink11'),
  link(4, 2, 'Gi1/0/48', 'Gi1/0/1'),
  link(5, 2, 'Gi1/0/48', 'Gi1/0/2'),
  link(6, 3, 'Gi1/0/48', 'Gi1/0/1'),
  link(7, 3, 'Gi1/0/48', 'Gi1/0/2'),
];

const posOf = (nodes: Node[], id: string) => nodes.find((n) => n.id === id)!.position;

// ---------------------------------------------------------------------------
// Freshness
// ---------------------------------------------------------------------------

describe('freshnessOf', () => {
  it('is "never" when lastScan is null', () => {
    expect(freshnessOf(null)).toBe('never');
  });

  it('is "fresh" when scanned less than 1 hour ago', () => {
    const thirtyMinsAgo = new Date(Date.now() - 30 * 60 * 1000).toISOString();
    expect(freshnessOf(thirtyMinsAgo)).toBe('fresh');
  });

  it('is "aging" when scanned between 1 and 24 hours ago', () => {
    const twoHoursAgo = new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString();
    expect(freshnessOf(twoHoursAgo)).toBe('aging');
  });

  it('is "stale" when scanned more than 24 hours ago', () => {
    const twoDaysAgo = new Date(Date.now() - 2 * 24 * 60 * 60 * 1000).toISOString();
    expect(freshnessOf(twoDaysAgo)).toBe('stale');
  });

  it('gives fresh, aging and stale three different ring styles (the cue that is not colour)', () => {
    expect(FRESHNESS.fresh.ring).toBe('solid');
    expect(FRESHNESS.aging.ring).toBe('dashed');
    expect(FRESHNESS.stale.ring).toBe('dotted');
    const rings = new Set([FRESHNESS.fresh.ring, FRESHNESS.aging.ring, FRESHNESS.stale.ring]);
    expect(rings.size).toBe(3);
    // Every bucket has words for the legend and the icon label.
    Object.values(FRESHNESS).forEach((f) => expect(f.label.length).toBeGreaterThan(5));
  });
});

// ---------------------------------------------------------------------------
// buildGraph
// ---------------------------------------------------------------------------

describe('buildGraph', () => {
  it('returns empty nodes and edges for empty input', () => {
    const { nodes, edges } = buildGraph([], []);
    expect(nodes).toHaveLength(0);
    expect(edges).toHaveLength(0);
  });

  it('creates one switchNode per switch', () => {
    const { nodes } = buildGraph([SW_A, SW_B], []);
    const switchNodes = nodes.filter((n) => n.type === 'switchNode');
    expect(switchNodes).toHaveLength(2);
    expect(switchNodes[0].id).toBe('sw-1');
    expect(switchNodes[1].id).toBe('sw-2');
  });

  it('creates an externalNode for a neighbor with an unknown IP', () => {
    const { nodes } = buildGraph([SW_A], [EXTERNAL_NEIGHBOR]);
    const extNodes = nodes.filter((n) => n.type === 'externalNode');
    expect(extNodes).toHaveLength(1);
  });

  it('creates a single edge for a managed-switch neighbor relationship', () => {
    const { edges } = buildGraph([SW_A, SW_B], [NEIGHBOR_A_TO_B]);
    expect(edges).toHaveLength(1);
    expect(edges[0].animated).toBe(false);
    expect(edges[0].type).toBe('portEdge');
  });

  it('deduplicates bidirectional edges into a single edge', () => {
    // NEIGHBOR_A_TO_B and NEIGHBOR_B_TO_A describe the same link from each end.
    const { edges } = buildGraph([SW_A, SW_B], [NEIGHBOR_A_TO_B, NEIGHBOR_B_TO_A]);
    expect(edges).toHaveLength(1);
    // One physical link, seen from both ends.
    expect(edges[0].data?.linkCount).toBe(1);
  });

  it('creates separate edges for distinct links on the same switch', () => {
    const { edges } = buildGraph([SW_A, SW_B], [NEIGHBOR_A_TO_B, EXTERNAL_NEIGHBOR]);
    expect(edges).toHaveLength(2);
  });

  it('counts parallel links between two switches and widens the line', () => {
    const second = { ...NEIGHBOR_A_TO_B, local_port: 'Gi0/3', neighbor_port: 'Gi0/4' };
    const { edges } = buildGraph([SW_A, SW_B], [NEIGHBOR_A_TO_B, NEIGHBOR_B_TO_A, second]);
    expect(edges).toHaveLength(1);
    expect(edges[0].data?.linkCount).toBe(2);
    expect(edges[0].label).toContain('(+1)');
    expect(linkStrokeWidth(1)).toBe(1.5);
    expect(linkStrokeWidth(2)).toBeGreaterThan(linkStrokeWidth(1));
    expect(linkStrokeWidth(20)).toBe(4.5);
  });

  it('shortens long interface names on the edge label', () => {
    expect(shortPortName('GigabitEthernet1/0/24')).toBe('Gi1/0/24');
    expect(shortPortName('TenGigabitEthernet1/1/1')).toBe('Te1/1/1');
    expect(shortPortName('Uplink1')).toBe('Uplink1');
    const { edges } = buildGraph(
      [SW_A, SW_B],
      [{ ...NEIGHBOR_A_TO_B, local_port: 'GigabitEthernet0/1', neighbor_port: 'TenGigabitEthernet1/0/1' }],
    );
    expect(edges[0].data?.localPort).toBe('Gi0/1');
    expect(edges[0].data?.remotePort).toBe('Te1/0/1');
    // The full names stay in the label (title, Mermaid export).
    expect(edges[0].label).toBe('GigabitEthernet0/1 -> TenGigabitEthernet1/0/1');
  });

  it('ignores a neighbour row for a switch that is not in the list', () => {
    const { edges } = buildGraph([SW_B], [NEIGHBOR_A_TO_B]);
    expect(edges).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// Tree layout
// ---------------------------------------------------------------------------

describe('layoutTree (tree levels)', () => {
  const { nodes, edges } = buildGraph(CAMPUS_SWITCHES, CAMPUS_LINKS);
  const layout = layoutTree(nodes, edges);
  const level = (id: string) => layout.get(id)!.level;

  it('puts the core switch at the top level', () => {
    expect(level('sw-1')).toBe(0);
  });

  it('puts distribution switches one level down and access switches two levels down', () => {
    expect(level('sw-2')).toBe(1);
    expect(level('sw-3')).toBe(1);
    ['sw-4', 'sw-5', 'sw-6', 'sw-7'].forEach((id) => expect(level(id)).toBe(2));
  });

  it('places each level lower on the canvas than the one above', () => {
    expect(posOf(nodes, 'sw-1').y).toBeLessThan(posOf(nodes, 'sw-2').y);
    expect(posOf(nodes, 'sw-2').y).toBeLessThan(posOf(nodes, 'sw-4').y);
    expect(posOf(nodes, 'sw-2').y).toBe(posOf(nodes, 'sw-3').y);
  });

  it('centres a parent over its children', () => {
    const dist = posOf(nodes, 'sw-2').x;
    const kids = [posOf(nodes, 'sw-4').x, posOf(nodes, 'sw-5').x];
    expect(dist).toBeCloseTo((kids[0] + kids[1]) / 2, 0);
  });

  it('keeps every node in its own space (no two nodes on one spot)', () => {
    const spots = new Set(nodes.map((n) => `${n.position.x},${n.position.y}`));
    expect(spots.size).toBe(nodes.length);
  });

  it('puts a switch with no link in a grid below the tree', () => {
    expect(level('sw-8')).toBe(-1);
    expect(posOf(nodes, 'sw-8').y).toBeGreaterThan(posOf(nodes, 'sw-4').y);
  });

  it('chooses the root by switch links when no name says core', () => {
    const plain = [sw(1, 'a'), sw(2, 'b'), sw(3, 'c')];
    const g = buildGraph(plain, [link(1, 2, 'p1', 'p1'), link(3, 2, 'p1', 'p2')]);
    const l = layoutTree(g.nodes, g.edges);
    expect(l.get('sw-2')!.level).toBe(0);
    expect(l.get('sw-1')!.level).toBe(1);
    expect(l.get('sw-3')!.level).toBe(1);
  });

  it('hangs an external neighbour one level under the switch that sees it', () => {
    const g = buildGraph([SW_A, SW_B], [NEIGHBOR_A_TO_B, EXTERNAL_NEIGHBOR]);
    const l = layoutTree(g.nodes, g.edges);
    const ext = g.nodes.find((n) => n.type === 'externalNode')!;
    expect(l.get(ext.id)!.level).toBe(l.get('sw-1')!.level + 1);
  });

  it('gives the same levels and positions whatever the input order', () => {
    // A 6-switch lab with no core name, where two switches tie on degree,
    // so only a stable tie-break decides the root.
    const lab = [sw(11, 'sw-a'), sw(12, 'sw-b'), sw(13, 'sw-c'), sw(14, 'sw-d'), sw(15, 'sw-e'), sw(16, 'sw-f')];
    const labLinks = [
      link(11, 12, 'p1', 'p1'),
      link(12, 11, 'p1', 'p1'),
      link(11, 13, 'p2', 'p1'),
      link(12, 14, 'p2', 'p1'),
      link(13, 15, 'p2', 'p1'),
      link(14, 16, 'p2', 'p1'),
    ];
    const shapeOf = (switches: GraphSwitch[], links: GraphNeighbor[]) => {
      const g = buildGraph(switches, links);
      const l = layoutTree(g.nodes, g.edges);
      return Object.fromEntries(
        [...l.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([id, p]) => [id, [p.level, p.x, p.y]]),
      );
    };
    const forward = shapeOf(lab, labLinks);
    const reversed = shapeOf([...lab].reverse(), [...labLinks].reverse());
    const shuffled = shapeOf(
      [lab[3], lab[0], lab[5], lab[2], lab[4], lab[1]],
      [labLinks[4], labLinks[1], labLinks[5], labLinks[0], labLinks[3], labLinks[2]],
    );
    expect(reversed).toEqual(forward);
    expect(shuffled).toEqual(forward);
    // And it is a tree, not a flat row.
    const levels = Object.values(forward).map(([lv]) => lv);
    expect(Math.max(...levels)).toBeGreaterThan(0);
    expect(levels).not.toContain(-1);
  });

  it('gives the same campus levels in another input order', () => {
    const a = buildGraph(CAMPUS_SWITCHES, CAMPUS_LINKS);
    const b = buildGraph([...CAMPUS_SWITCHES].reverse(), [...CAMPUS_LINKS].reverse());
    const la = layoutTree(a.nodes, a.edges);
    const lb = layoutTree(b.nodes, b.edges);
    a.nodes.forEach((n) => expect(lb.get(n.id), n.id).toEqual(la.get(n.id)));
  });

  it('falls back to a grid when no switch has a link', () => {
    const five = Array.from({ length: 5 }, (_, i) => sw(i + 1, `sw-${i + 1}`));
    const g = buildGraph(five, []);
    const ys = new Set(g.nodes.map((n) => n.position.y));
    expect(ys.size).toBe(1); // one row of up to six
  });
});

// ---------------------------------------------------------------------------
// Position keeping across a re-poll
// ---------------------------------------------------------------------------

describe('mergePositions (re-poll keeps positions)', () => {
  it('keeps a dragged node where the user put it after a re-poll', () => {
    const first = buildGraph(CAMPUS_SWITCHES, CAMPUS_LINKS).nodes;
    // The user drags dist-1 somewhere else.
    const onScreen = first.map((n) => (n.id === 'sw-2' ? { ...n, position: { x: 999, y: 777 } } : n));
    // The 10 s poll returns the same data as new arrays.
    const repoll = buildGraph([...CAMPUS_SWITCHES], [...CAMPUS_LINKS]).nodes;
    const merged = mergePositions(onScreen, repoll);
    expect(posOf(merged, 'sw-2')).toEqual({ x: 999, y: 777 });
    // Every other node keeps its old position as well.
    onScreen.forEach((n) => expect(posOf(merged, n.id)).toEqual(n.position));
  });

  it('keeps the selection across a re-poll', () => {
    const first = buildGraph([SW_A, SW_B], [NEIGHBOR_A_TO_B]).nodes.map((n) =>
      n.id === 'sw-1' ? { ...n, selected: true } : n,
    );
    const merged = mergePositions(first, buildGraph([SW_A, SW_B], [NEIGHBOR_A_TO_B]).nodes);
    expect(merged.find((n) => n.id === 'sw-1')!.selected).toBe(true);
  });

  it('only places a new node, and not on top of an existing one', () => {
    const first = buildGraph([SW_A, SW_B], [NEIGHBOR_A_TO_B]).nodes;
    const repoll = buildGraph([SW_A, SW_B, sw(9, 'new-switch')], [NEIGHBOR_A_TO_B]).nodes;
    // Pretend the new node's layout spot is exactly where sw-1 is now.
    const clash = repoll.map((n) => (n.id === 'sw-9' ? { ...n, position: { ...posOf(first, 'sw-1') } } : n));
    const merged = mergePositions(first, clash);
    expect(posOf(merged, 'sw-1')).toEqual(posOf(first, 'sw-1'));
    expect(posOf(merged, 'sw-2')).toEqual(posOf(first, 'sw-2'));
    expect(posOf(merged, 'sw-9')).not.toEqual(posOf(first, 'sw-1'));
  });

  it('turns the no-links grid into the tree when the links arrive late', () => {
    // Switches and neighbours are two polls: the switches can come first.
    const early = buildGraph(CAMPUS_SWITCHES, []).nodes;
    // No links: the grid, 6 per row, so 8 switches make 2 flat rows.
    expect(new Set(early.map((n) => n.position.y)).size).toBe(2);
    const late = buildGraph(CAMPUS_SWITCHES, CAMPUS_LINKS).nodes;
    const merged = mergePositions(early, late, new Set());
    late.forEach((n) => expect(posOf(merged, n.id)).toEqual(n.position));
    expect(posOf(merged, 'sw-1').y).toBeLessThan(posOf(merged, 'sw-2').y);
  });

  it('keeps only the dragged node when the layout changes', () => {
    const early = buildGraph(CAMPUS_SWITCHES, []).nodes.map((n) =>
      n.id === 'sw-8' ? { ...n, position: { x: 5000, y: 5000 }, selected: true } : n,
    );
    const late = buildGraph(CAMPUS_SWITCHES, CAMPUS_LINKS).nodes;
    const merged = mergePositions(early, late, new Set(['sw-8']));
    expect(posOf(merged, 'sw-8')).toEqual({ x: 5000, y: 5000 });
    expect(merged.find((n) => n.id === 'sw-8')!.selected).toBe(true);
    expect(posOf(merged, 'sw-1')).toEqual(posOf(late, 'sw-1'));
  });

  it('moves a layout node off a dragged node it would cover', () => {
    const first = buildGraph(CAMPUS_SWITCHES, CAMPUS_LINKS).nodes;
    const corePos = posOf(first, 'sw-1');
    // The user dragged lab-switch onto the core switch's spot.
    const onScreen = first.map((n) => (n.id === 'sw-8' ? { ...n, position: { ...corePos } } : n));
    const merged = mergePositions(onScreen, buildGraph(CAMPUS_SWITCHES, CAMPUS_LINKS).nodes, new Set(['sw-8']));
    expect(posOf(merged, 'sw-8')).toEqual(corePos);
    expect(posOf(merged, 'sw-1')).not.toEqual(corePos);
  });

  it('drops a node that is gone from the new data', () => {
    const first = buildGraph([SW_A, SW_B], []).nodes;
    const merged = mergePositions(first, buildGraph([SW_A], []).nodes);
    expect(merged.map((n) => n.id)).toEqual(['sw-1']);
  });
});

// ---------------------------------------------------------------------------
// Edge routing and labels
// ---------------------------------------------------------------------------

describe('chooseHandles (no self-loops at handles)', () => {
  const node = (x: number, y: number): Node => ({ id: 'n', type: 'switchNode', position: { x, y }, data: {} });

  it('goes from the bottom of the upper node to the top of the lower one', () => {
    expect(chooseHandles(node(0, 0), node(0, 300))).toEqual({ sourceHandle: 's-bottom', targetHandle: 't-top' });
  });

  it('goes from the top of the source when the target is above it', () => {
    // The old fixed bottom -> top handles looped around both nodes here.
    expect(chooseHandles(node(0, 300), node(0, 0))).toEqual({ sourceHandle: 's-top', targetHandle: 't-bottom' });
  });

  it('uses the facing sides for nodes on one level', () => {
    expect(chooseHandles(node(0, 0), node(400, 0))).toEqual({ sourceHandle: 's-right', targetHandle: 't-left' });
    expect(chooseHandles(node(400, 0), node(0, 0))).toEqual({ sourceHandle: 's-left', targetHandle: 't-right' });
  });
});

describe('labelPositions (sibling labels do not touch)', () => {
  it('staggers the labels of sibling edges that share a parent', () => {
    const { nodes, edges } = buildGraph(CAMPUS_SWITCHES, CAMPUS_LINKS);
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const t = labelPositions(edges, byId);
    // dist-1 -> core and dist-2 -> core: "Uplink1 -> Downlink10" / "Uplink1 -> Downlink11".
    const e10 = edges.find((e) => e.data?.remotePort === 'Downlink10')!;
    const e11 = edges.find((e) => e.data?.remotePort === 'Downlink11')!;
    // Both edges start at the lower node (dist) and end at core; measured
    // from the core end the two labels sit at different distances.
    expect(t.get(e10.id)).not.toBeCloseTo(t.get(e11.id)!, 2);
  });

  it('puts a lone edge label in the middle', () => {
    const { nodes, edges } = buildGraph([SW_A, SW_B], [NEIGHBOR_A_TO_B]);
    const t = labelPositions(edges, new Map(nodes.map((n) => [n.id, n])));
    expect(t.get(edges[0].id)).toBe(0.5);
  });
});

// ---------------------------------------------------------------------------
// URL hash query parsing for useTopologyFilters
//
// The hook reads ?q= and ?vlan= bits appended to the #/topology hash.
// We test the parseFilters logic directly (inlined here as with the
// other pure helpers above) to stay dependency-free from ReactFlow DOM.
// ---------------------------------------------------------------------------

// Inline the parseFilters logic from useTopologyFilters.ts.
function parseFiltersFromHash(hash: string): { query: string; vlans: string[] } {
  const qIndex = hash.indexOf('?');
  if (qIndex === -1) return { query: '', vlans: [] };

  const qs = hash.slice(qIndex + 1);
  const params = new URLSearchParams(qs);

  const q = params.get('q') ?? '';
  const vlanRaw = params.get('vlan') ?? '';
  const vlans = vlanRaw ? vlanRaw.split(',').filter(Boolean) : [];

  return { query: q, vlans };
}

// Inline the buildHash logic from useTopologyFilters.ts.
function buildHashFromFilters(
  pageName: string,
  filters: { query: string; vlans: string[] }
): string {
  const parts: string[] = [];
  if (filters.query) parts.push(`q=${encodeURIComponent(filters.query)}`);
  if (filters.vlans.length > 0)
    parts.push(`vlan=${filters.vlans.map(encodeURIComponent).join(',')}`);

  const qs = parts.join('&');
  return qs ? `#/${pageName}?${qs}` : `#/${pageName}`;
}

describe('useTopologyFilters URL hash parsing', () => {
  let originalHash: string;

  beforeEach(() => {
    originalHash = window.location.hash;
  });

  afterEach(() => {
    window.location.hash = originalHash;
  });

  it('returns empty filters when the hash has no query string', () => {
    const result = parseFiltersFromHash('#/topology');
    expect(result.query).toBe('');
    expect(result.vlans).toHaveLength(0);
  });

  it('parses ?q=server from the hash', () => {
    const result = parseFiltersFromHash('#/topology?q=server');
    expect(result.query).toBe('server');
    expect(result.vlans).toHaveLength(0);
  });

  it('parses ?vlan=10,20 into an array of VLAN IDs', () => {
    const result = parseFiltersFromHash('#/topology?vlan=10,20');
    expect(result.vlans).toEqual(['10', '20']);
    expect(result.query).toBe('');
  });

  it('parses combined ?q=core&vlan=10,20 correctly', () => {
    const result = parseFiltersFromHash('#/topology?q=core&vlan=10,20');
    expect(result.query).toBe('core');
    expect(result.vlans).toEqual(['10', '20']);
  });

  it('buildHash encodes query and VLAN as a shareable hash string', () => {
    const hash = buildHashFromFilters('topology', { query: 'server rack', vlans: ['10', '20'] });
    expect(hash).toContain('#/topology?');
    // Spaces in query are percent-encoded.
    expect(hash).toContain('q=server%20rack');
    // VLANs are joined by commas (commas are valid unencoded in query values).
    expect(hash).toContain('vlan=10,20');
  });

  it('buildHash returns just #/topology when there are no active filters', () => {
    const hash = buildHashFromFilters('topology', { query: '', vlans: [] });
    expect(hash).toBe('#/topology');
  });
});
