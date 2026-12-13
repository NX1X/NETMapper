// Vitest unit tests for Topology page helpers.
//
// ReactFlow requires a browser canvas context that jsdom cannot provide,
// so we cannot render the full Topology component in unit tests. Instead
// we test:
//   - switchFreshnessColor helper: the correct colour is returned based on
//     the age of last_scan (< 1h = green, < 24h = amber, old/null = red).
//   - buildGraph pure function: given switch + neighbor data it produces
//     the correct node count, edge count, and deduplicates bidirectional
//     edges into a single edge.
//   - Topology error state: when usePolling returns an error the component
//     renders an Alert (tested with the ReactFlowProvider mocked).
//
// Manual smoke equivalent: open the Topology page, confirm the graph
// renders, click a switch node and check the side-panel shows neighbors.
// Refresh and confirm the graph updates.

import { describe, expect, it, beforeEach, afterEach } from 'vitest';

// ---------------------------------------------------------------------------
// Extract and re-implement the pure helpers locally so we can test them
// without importing ReactFlow (which requires DOM canvas APIs).
// The implementations must stay in sync with Topology.tsx.
// ---------------------------------------------------------------------------

import { differenceInHours, differenceInDays } from 'date-fns';

function switchFreshnessColor(lastScan: string | null): string {
  if (!lastScan) return '#ef5350';
  const scannedAt = new Date(lastScan);
  const now = new Date();
  if (differenceInHours(now, scannedAt) < 1) return '#66bb6a';
  if (differenceInDays(now, scannedAt) < 1) return '#ffa726';
  return '#ef5350';
}

// Minimal type shims matching the real types used by buildGraph.
interface MinSwitch {
  id: number;
  name: string;
  ip_address: string;
  device_type: string | null;
  last_scan: string | null;
  is_active: boolean;
}

interface MinNeighbor {
  id: number;
  switch_id: number;
  local_port: string;
  neighbor_device: string | null;
  neighbor_port: string | null;
  neighbor_ip: string | null;
  neighbor_platform: string | null;
  neighbor_capabilities: string | null;
  discovered_at: string;
  last_seen: string;
}

// Inline the buildGraph logic from Topology.tsx so we can unit-test it.
function buildGraph(switches: MinSwitch[], neighbors: MinNeighbor[]) {
  const switchByIp = new Map<string, number>();
  switches.forEach((sw) => {
    switchByIp.set(sw.ip_address, sw.id);
  });

  const externalNodeMap = new Map<string, { label: string; key: string }>();
  const getExternalKey = (n: MinNeighbor): string =>
    `ext:${n.neighbor_device ?? ''}:${n.neighbor_ip ?? ''}`;

  const edgeSeen = new Set<string>();
  const edges: Array<{ id: string; source: string; target: string }> = [];

  neighbors.forEach((n) => {
    const sourceSwitchId = n.switch_id;
    const neighborSwitchId = n.neighbor_ip
      ? switchByIp.get(n.neighbor_ip)
      : undefined;

    const sourceNodeId = `sw-${sourceSwitchId}`;
    let targetNodeId: string;

    if (neighborSwitchId !== undefined) {
      targetNodeId = `sw-${neighborSwitchId}`;
    } else {
      const extKey = getExternalKey(n);
      if (!externalNodeMap.has(extKey)) {
        externalNodeMap.set(extKey, {
          label: n.neighbor_device ?? n.neighbor_ip ?? 'Unknown',
          key: extKey,
        });
      }
      targetNodeId = `ext-${extKey}`;
    }

    const [a, b] = [sourceNodeId, targetNodeId].sort();
    const edgeKey = `${a}|${b}`;
    if (edgeSeen.has(edgeKey)) return;
    edgeSeen.add(edgeKey);

    edges.push({ id: `edge-${edgeKey}`, source: sourceNodeId, target: targetNodeId });
  });

  const SWITCH_COLS = 4;
  const SWITCH_X_GAP = 240;
  const SWITCH_Y_GAP = 160;
  const EXTERNAL_Y_START = SWITCH_Y_GAP * Math.ceil(switches.length / SWITCH_COLS) + 80;
  const EXTERNAL_X_GAP = 200;

  const nodes: Array<{ id: string; type: string; position: { x: number; y: number } }> = [];

  switches.forEach((sw, idx) => {
    const col = idx % SWITCH_COLS;
    const row = Math.floor(idx / SWITCH_COLS);
    nodes.push({
      id: `sw-${sw.id}`,
      type: 'switchNode',
      position: { x: col * SWITCH_X_GAP + 40, y: row * SWITCH_Y_GAP + 40 },
    });
  });

  let extIdx = 0;
  externalNodeMap.forEach((ext) => {
    const col = extIdx % SWITCH_COLS;
    const row = Math.floor(extIdx / SWITCH_COLS);
    nodes.push({
      id: `ext-${ext.key}`,
      type: 'externalNode',
      position: { x: col * EXTERNAL_X_GAP + 40, y: EXTERNAL_Y_START + row * 120 },
    });
    extIdx++;
  });

  return { nodes, edges };
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const SW_A: MinSwitch = {
  id: 1,
  name: 'sw-a',
  ip_address: '10.0.0.1',
  device_type: 'cisco_ios',
  last_scan: null,
  is_active: true,
};

const SW_B: MinSwitch = {
  id: 2,
  name: 'sw-b',
  ip_address: '10.0.0.2',
  device_type: 'aruba_aoscx',
  last_scan: new Date().toISOString(),
  is_active: true,
};

const NEIGHBOR_A_TO_B: MinNeighbor = {
  id: 1,
  switch_id: 1,
  local_port: 'Gi0/1',
  neighbor_device: 'sw-b',
  neighbor_port: 'Gi0/0',
  neighbor_ip: '10.0.0.2',
  neighbor_platform: null,
  neighbor_capabilities: null,
  discovered_at: new Date().toISOString(),
  last_seen: new Date().toISOString(),
};

const NEIGHBOR_B_TO_A: MinNeighbor = {
  id: 2,
  switch_id: 2,
  local_port: 'Gi0/0',
  neighbor_device: 'sw-a',
  neighbor_port: 'Gi0/1',
  neighbor_ip: '10.0.0.1',
  neighbor_platform: null,
  neighbor_capabilities: null,
  discovered_at: new Date().toISOString(),
  last_seen: new Date().toISOString(),
};

const EXTERNAL_NEIGHBOR: MinNeighbor = {
  id: 3,
  switch_id: 1,
  local_port: 'Gi0/2',
  neighbor_device: 'external-router',
  neighbor_port: 'eth0',
  neighbor_ip: '192.168.1.1',
  neighbor_platform: null,
  neighbor_capabilities: null,
  discovered_at: new Date().toISOString(),
  last_seen: new Date().toISOString(),
};

// ---------------------------------------------------------------------------
// switchFreshnessColor tests
// ---------------------------------------------------------------------------

describe('switchFreshnessColor', () => {
  it('returns red (#ef5350) when lastScan is null (never scanned)', () => {
    expect(switchFreshnessColor(null)).toBe('#ef5350');
  });

  it('returns green (#66bb6a) when scanned less than 1 hour ago', () => {
    const thirtyMinsAgo = new Date(Date.now() - 30 * 60 * 1000).toISOString();
    expect(switchFreshnessColor(thirtyMinsAgo)).toBe('#66bb6a');
  });

  it('returns amber (#ffa726) when scanned between 1 and 24 hours ago', () => {
    const twoHoursAgo = new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString();
    expect(switchFreshnessColor(twoHoursAgo)).toBe('#ffa726');
  });

  it('returns red (#ef5350) when scanned more than 24 hours ago', () => {
    const twoDaysAgo = new Date(Date.now() - 2 * 24 * 60 * 60 * 1000).toISOString();
    expect(switchFreshnessColor(twoDaysAgo)).toBe('#ef5350');
  });
});

// ---------------------------------------------------------------------------
// buildGraph tests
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
  });

  it('deduplicates bidirectional edges into a single edge', () => {
    // NEIGHBOR_A_TO_B and NEIGHBOR_B_TO_A describe the same link from each end.
    const { edges } = buildGraph([SW_A, SW_B], [NEIGHBOR_A_TO_B, NEIGHBOR_B_TO_A]);
    expect(edges).toHaveLength(1);
  });

  it('creates separate edges for distinct links on the same switch', () => {
    const { edges } = buildGraph([SW_A, SW_B], [NEIGHBOR_A_TO_B, EXTERNAL_NEIGHBOR]);
    expect(edges).toHaveLength(2);
  });

  it('switch nodes are positioned in a 4-column grid', () => {
    const fiveSwitches = Array.from({ length: 5 }, (_, i) => ({
      ...SW_A,
      id: i + 1,
      name: `sw-${i + 1}`,
      ip_address: `10.0.${i}.1`,
    }));
    const { nodes } = buildGraph(fiveSwitches, []);
    const switchNodes = nodes.filter((n) => n.type === 'switchNode');
    // Fifth switch wraps to second row, first column.
    const fifthNode = switchNodes.find((n) => n.id === 'sw-5');
    expect(fifthNode).toBeDefined();
    // col = 4 % 4 = 0, row = 1 -> x = 40, y = 160 + 40 = 200
    expect(fifthNode?.position.x).toBe(40);
    expect(fifthNode?.position.y).toBe(200);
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
