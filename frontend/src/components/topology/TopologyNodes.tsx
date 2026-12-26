// Topology nodes and the port edge, in the Field Notebook style.
//
// - SwitchNode: raised card. The ring shows scan freshness twice: by line
//   style (solid, dashed, dotted) and by an icon with a text label, so it
//   does not rely on colour. Search, path and selection draw an outline
//   outside the ring; the accent marks the traced path only.
// - ExternalNode: unmanaged neighbour, dashed outline, no fill.
// - PortEdge: a straight line between the facing sides of two nodes, no
//   animation, with a two-line port label placed where labelPositions() says.
//
// Every node has a source and a target handle on each side; the edge picks
// a pair with chooseHandles(), so it never loops around a node.

import React from 'react';
import { Handle, Position, type EdgeProps, type NodeProps } from 'reactflow';
import { Box, Typography, useMediaQuery, useTheme } from '@mui/material';
import {
  CheckCircleOutlined as FreshIcon,
  ErrorOutlined as StaleIcon,
  HelpOutlined as NeverIcon,
  Schedule as AgingIcon,
} from '@mui/icons-material';
import { inkOn } from '../../theme/dataviz';
import { FRESHNESS, type ExternalNodeData, type Freshness, type PortEdgeData, type SwitchNodeData } from './graph';

const SIDES: Array<[Position, string]> = [
  [Position.Top, 'top'],
  [Position.Bottom, 'bottom'],
  [Position.Left, 'left'],
  [Position.Right, 'right'],
];

// Invisible handles: the graph is read-only, they only anchor edges.
const HANDLE_STYLE: React.CSSProperties = {
  opacity: 0,
  width: 6,
  height: 6,
  minWidth: 0,
  minHeight: 0,
  border: 'none',
  pointerEvents: 'none',
};

const NodeHandles: React.FC = () => (
  <>
    {SIDES.map(([pos, side]) => (
      <React.Fragment key={side}>
        <Handle type="target" id={`t-${side}`} position={pos} isConnectable={false} style={HANDLE_STYLE} />
        <Handle type="source" id={`s-${side}`} position={pos} isConnectable={false} style={HANDLE_STYLE} />
      </React.Fragment>
    ))}
  </>
);

const FRESHNESS_ICON: Record<Freshness, typeof FreshIcon> = {
  fresh: FreshIcon,
  aging: AgingIcon,
  stale: StaleIcon,
  never: NeverIcon,
};

/** Legend for the node ring: a ring sample, the icon and the words. */
export const FreshnessLegend: React.FC = () => {
  const nm = useTheme().nm;
  return (
    <Box
      component="ul"
      aria-label="Scan freshness"
      sx={{ display: 'flex', flexWrap: 'wrap', gap: 1.5, m: 0, p: 0, listStyle: 'none' }}
    >
      {(Object.keys(FRESHNESS) as Freshness[]).map((f) => {
        const info = FRESHNESS[f];
        const Icon = FRESHNESS_ICON[f];
        return (
          <Box component="li" key={f} sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
            <Box
              aria-hidden
              sx={{
                width: 18,
                height: 12,
                borderRadius: '3px',
                border: `2px ${info.ring} ${nm[info.tone]}`,
                background: nm.surfaceRaised,
              }}
            />
            <Icon aria-hidden sx={{ fontSize: 16, color: nm[info.tone] }} />
            <Typography variant="caption">{info.label}</Typography>
          </Box>
        );
      })}
    </Box>
  );
};

/** Native tooltip of a node: its name, then model and firmware when known. */
function nodeTitle(label: string, firmware?: string): string {
  return firmware ? `${label}\n${firmware}` : label;
}

export const SwitchNode: React.FC<NodeProps<SwitchNodeData>> = ({ data, selected }) => {
  const theme = useTheme();
  const nm = theme.nm;
  const prefersReducedMotion = useMediaQuery('(prefers-reduced-motion: reduce)');
  const freshness: Freshness = data.freshness ?? 'never';
  const info = FRESHNESS[freshness];
  const ringColor = nm[info.tone];
  const Icon = FRESHNESS_ICON[freshness];

  // One outline outside the ring for the view state. The accent is kept
  // for the traced path, the one thing that needs attention on this view.
  const outline = data.onPath
    ? `3px solid ${nm.accent}`
    : data.highlighted
      ? `3px solid ${nm.brand}`
      : selected
        ? `2px solid ${nm.focus}`
        : 'none';

  const fill = data.heatmapColor ?? nm.surfaceRaised;
  const ink = data.heatmapColor ? inkOn(data.heatmapColor) : nm.text;
  const subInk = data.heatmapColor ? ink : nm.textMuted;

  return (
    <Box
      data-freshness={freshness}
      data-ring={info.ring}
      sx={{
        background: fill,
        color: ink,
        border: `2px ${info.ring} ${ringColor}`,
        borderRadius: `${nm.radius.input}px`,
        outline,
        outlineOffset: 2,
        px: 1.25,
        py: 1,
        minWidth: 160,
        maxWidth: 200,
        boxShadow: 'none',
        cursor: 'pointer',
        opacity: data.dimmed ? 0.25 : 1,
        transition: prefersReducedMotion ? 'none' : 'opacity 150ms',
      }}
    >
      <NodeHandles />
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, mb: 0.25 }}>
        <Icon
          role="img"
          aria-label={info.label}
          titleAccess={info.label}
          data-testid={`freshness-icon-${freshness}`}
          sx={{ fontSize: 16, color: data.heatmapColor ? ink : ringColor, flexShrink: 0 }}
        />
        <Typography
          variant="body2"
          noWrap
          title={nodeTitle(data.label, data.firmware)}
          sx={{ fontWeight: 600, color: 'inherit' }}
        >
          {data.label}
        </Typography>
      </Box>
      <Typography variant="caption" noWrap sx={{ color: subInk, display: 'block' }}>
        {data.vendor}
      </Typography>
      <Typography variant="mono" noWrap component="div" sx={{ color: subInk, fontSize: '0.75rem' }}>
        {data.ip}
      </Typography>
      {data.heatmapVlan !== undefined && (
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, mt: 0.5 }}>
          <Box
            aria-hidden
            sx={{
              width: 10,
              height: 10,
              borderRadius: '2px',
              background: data.heatmapVlanColor,
              outline: `1px solid ${ink}`,
              flexShrink: 0,
            }}
          />
          <Typography variant="mono" noWrap component="div" sx={{ color: ink, fontSize: '0.75rem' }}>
            VLAN {data.heatmapVlan} {Math.round((data.heatmapDensity ?? 0) * 100)}%
          </Typography>
        </Box>
      )}
    </Box>
  );
};

export const ExternalNode: React.FC<NodeProps<ExternalNodeData>> = ({ data, selected }) => {
  const theme = useTheme();
  const nm = theme.nm;
  const prefersReducedMotion = useMediaQuery('(prefers-reduced-motion: reduce)');
  const outline = data.onPath ? `3px solid ${nm.accent}` : selected ? `2px solid ${nm.focus}` : 'none';

  return (
    <Box
      sx={{
        background: 'transparent',
        border: `1.5px dashed ${nm.diagramNode}`,
        borderRadius: `${nm.radius.input}px`,
        outline,
        outlineOffset: 2,
        px: 1,
        py: 0.5,
        minWidth: 120,
        maxWidth: 160,
        cursor: 'pointer',
        opacity: data.dimmed ? 0.25 : 1,
        transition: prefersReducedMotion ? 'none' : 'opacity 150ms',
      }}
    >
      <NodeHandles />
      <Typography
        variant="caption"
        noWrap
        title={nodeTitle(data.label, data.firmware)}
        sx={{ color: 'text.secondary', display: 'block' }}
      >
        {data.label}
      </Typography>
    </Box>
  );
};

// Port label metrics: IBM Plex Mono at 12px is 0.6em per glyph.
const LABEL_FONT_PX = 12;
const GLYPH_PX = LABEL_FONT_PX * 0.6;

export const PortEdge: React.FC<EdgeProps<PortEdgeData>> = ({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  label,
  style,
  data,
}) => {
  const theme = useTheme();
  const nm = theme.nm;
  const t = data?.labelT ?? 0.5;
  const lx = sourceX + (targetX - sourceX) * t;
  const ly = sourceY + (targetY - sourceY) * t;
  const extra = data && data.linkCount > 1 ? ` +${data.linkCount - 1}` : '';
  const lines = data?.localPort
    ? [data.localPort, data.remotePort ? `-> ${data.remotePort}${extra}` : extra.trim()].filter(Boolean)
    : typeof label === 'string' && label
      ? [label]
      : [];
  const w = Math.max(...lines.map((l) => l.length), 0) * GLYPH_PX + 10;
  const h = lines.length * (LABEL_FONT_PX + 2) + 6;

  return (
    <>
      <path
        id={id}
        className="react-flow__edge-path"
        d={`M ${sourceX},${sourceY} L ${targetX},${targetY}`}
        fill="none"
        style={style}
        strokeDasharray={data?.dash || undefined}
      />
      {/* Wide transparent stroke so the thin line is easy to hover. */}
      <path d={`M ${sourceX},${sourceY} L ${targetX},${targetY}`} fill="none" stroke="transparent" strokeWidth={12} />
      {lines.length > 0 && (
        <g transform={`translate(${lx - w / 2},${ly - h / 2})`} style={{ opacity: style?.opacity }}>
          <title>{typeof label === 'string' ? label : lines.join(' ')}</title>
          <rect width={w} height={h} rx={4} fill={nm.surfaceRaised} stroke={nm.border} />
          <text
            x={w / 2}
            y={3}
            textAnchor="middle"
            fontFamily={nm.font.mono}
            fontSize={LABEL_FONT_PX}
            fill={nm.textMuted}
          >
            {lines.map((line, i) => (
              <tspan key={i} x={w / 2} dy={i === 0 ? LABEL_FONT_PX : LABEL_FONT_PX + 2}>
                {line}
              </tspan>
            ))}
          </text>
        </g>
      )}
    </>
  );
};
