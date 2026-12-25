// Line drawings for EmptyState, in the Field Notebook style.
//
// Each drawing is stroke only: no fills, rounded line ends, 1.5px lines on a
// 120 x 80 grid. The main lines use `currentColor` (EmptyState sets it to the
// brand navy, light navy in dark mode). One small detail per drawing uses the
// amber accent (`--nm-accent`, written by the theme), which is a mark only,
// never text. A faint ruled line under the drawing stands for the notebook
// page.
//
// The drawings are decorative: the SVG is aria-hidden and not focusable. The
// sentence next to it carries the meaning.

import React from 'react';

export type EmptyDrawing =
  | 'switch'
  | 'devices'
  | 'neighbors'
  | 'topology'
  | 'alerts'
  | 'schedule'
  | 'channel'
  | 'rule'
  | 'dhcp'
  | 'scan'
  | 'chart'
  | 'search'
  | 'notebook';

/** The accent stroke. Falls back to the line colour outside the app theme. */
const ACCENT = 'var(--nm-accent, currentColor)';

const DRAWINGS: Record<EmptyDrawing, React.ReactNode> = {
  switch: (
    <>
      <rect x="18" y="28" width="84" height="22" rx="2" />
      {[26, 36, 46, 56, 66].map((x) => (
        <rect key={x} x={x} y="36" width="7" height="6" rx="1" />
      ))}
      <circle cx="92" cy="39" r="2" stroke={ACCENT} />
      <path d="M29.5 50 C29.5 62 46 60 46 70" strokeDasharray="3 4" />
    </>
  ),
  devices: (
    <>
      <rect x="20" y="24" width="46" height="30" rx="2" />
      <path d="M14 60 H72" />
      <rect x="82" y="30" width="18" height="30" rx="3" />
      <path d="M88 55 H94" />
      <path d="M84 22 Q91 15 98 22" stroke={ACCENT} />
    </>
  ),
  neighbors: (
    <>
      <rect x="10" y="30" width="32" height="18" rx="2" />
      <rect x="78" y="30" width="32" height="18" rx="2" />
      <path d="M16 39 H22 M28 39 H34" />
      <path d="M84 39 H90 M96 39 H102" />
      <path d="M42 39 H78" stroke={ACCENT} strokeDasharray="3 4" />
    </>
  ),
  topology: (
    <>
      <path d="M60 22 L30 56 M60 22 L90 56 M60 22 V56" />
      <circle cx="60" cy="18" r="5" stroke={ACCENT} />
      <circle cx="30" cy="60" r="5" />
      <circle cx="60" cy="60" r="5" />
      <circle cx="90" cy="60" r="5" />
    </>
  ),
  alerts: (
    <>
      <path d="M60 16 C48 16 42 25 42 36 V46 L36 54 H84 L78 46 V36 C78 25 72 16 60 16 Z" />
      <path d="M54 58 A6 6 0 0 0 66 58" />
      <path d="M53 35 L58 40 L67 31" stroke={ACCENT} />
    </>
  ),
  schedule: (
    <>
      <circle cx="60" cy="40" r="24" />
      <path d="M60 20 V23 M60 57 V60 M40 40 H43 M77 40 H80" />
      <path d="M60 40 V28" />
      <path d="M60 40 L70 46" stroke={ACCENT} />
    </>
  ),
  channel: (
    <>
      <rect x="34" y="24" width="58" height="36" rx="2" />
      <path d="M34 26 L63 44 L92 26" />
      <path d="M16 32 H26 M12 42 H26 M16 52 H26" stroke={ACCENT} />
    </>
  ),
  rule: (
    <>
      <rect x="38" y="16" width="44" height="54" rx="3" />
      <rect x="50" y="11" width="20" height="9" rx="2" />
      <path d="M56 34 H74 M56 45 H74 M56 56 H68" />
      <path d="M45 33 L47.5 35.5 L51 31" stroke={ACCENT} />
    </>
  ),
  dhcp: (
    <>
      <rect x="22" y="18" width="50" height="18" rx="2" />
      <rect x="22" y="42" width="50" height="18" rx="2" />
      <path d="M30 27 H40 M30 51 H40" />
      <path d="M72 51 H84" strokeDasharray="3 4" />
      <path d="M84 45 H100 L104 51 L100 57 H84 Z" stroke={ACCENT} />
    </>
  ),
  scan: (
    <>
      <circle cx="60" cy="42" r="10" />
      <circle cx="60" cy="42" r="20" />
      <circle cx="60" cy="42" r="30" strokeDasharray="3 5" />
      <path d="M60 42 L81 21" stroke={ACCENT} />
      <circle cx="74" cy="33" r="2" stroke={ACCENT} />
    </>
  ),
  chart: (
    <>
      <path d="M24 14 V64 H102" />
      <path d="M32 54 L48 44 L62 50 L80 30 L96 36" strokeDasharray="3 4" />
      <circle cx="80" cy="30" r="2.5" stroke={ACCENT} />
    </>
  ),
  search: (
    <>
      <circle cx="54" cy="36" r="17" />
      <path d="M66 48 L82 64" />
      <path d="M48 30 L60 42 M60 30 L48 42" stroke={ACCENT} />
    </>
  ),
  notebook: (
    <>
      <path d="M60 22 C50 16 30 16 22 20 V62 C30 58 50 58 60 64 C70 58 90 58 98 62 V20 C90 16 70 16 60 22 Z" />
      <path d="M60 22 V64" />
      <path d="M84 18 V32 L87 29 L90 32 V18" stroke={ACCENT} />
    </>
  ),
};

export interface EmptyStateDrawingProps {
  drawing: EmptyDrawing;
  /** Width in pixels; the height follows the 3:2 grid. */
  width?: number;
}

/** One decorative line drawing (aria-hidden). */
export const EmptyStateDrawing: React.FC<EmptyStateDrawingProps> = ({ drawing, width = 120 }) => (
  <svg
    width={width}
    height={(width * 2) / 3}
    viewBox="0 0 120 80"
    fill="none"
    stroke="currentColor"
    strokeWidth={1.5}
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
    focusable="false"
    data-testid={`empty-drawing-${drawing}`}
  >
    {DRAWINGS[drawing]}
    <path d="M8 75 H112" strokeOpacity={0.35} />
  </svg>
);
