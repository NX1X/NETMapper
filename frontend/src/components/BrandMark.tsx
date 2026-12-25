// BrandMark - the NETMapper radar sweep mark as inline SVG.
//
// Same geometry as brand/mark.svg and the website's Mark component, so the
// app, the website and the favicon show one logo. Rings and blips use
// currentColor (set it with the sx `color`, default primary.main). The
// sweep line and wedge use the CSS variable --nm-mark-sweep when an
// ancestor sets it, else the `sweepColor` prop, else the amber accent
// (lighter in dark mode).
//
// Decorative by default (aria-hidden). Pass `title` when the mark is the
// only thing that names NETMapper; it then gets role="img" and a <title>.

import React, { useId } from 'react';
import { Box, useTheme } from '@mui/material';
import type { SxProps, Theme } from '@mui/material';
import { tokensFor } from '../theme/tokens';

// The brand amber from the tokens (#c77700 light, #e29a2f dark). The mark
// keeps it even when an admin picks another accent: the mark is the
// product's logo, not a theme element (kit/style-language.md, "The mark").

export interface BrandMarkProps {
  /** Width and height in px. */
  size?: number;
  /** Accessible name. Without it the mark is aria-hidden. */
  title?: string;
  /** Colour of the sweep line and wedge. Default: amber for the theme mode. */
  sweepColor?: string;
  sx?: SxProps<Theme>;
  'data-testid'?: string;
}

export const BrandMark: React.FC<BrandMarkProps> = ({
  size = 32,
  title,
  sweepColor,
  sx,
  'data-testid': testId,
}) => {
  const theme = useTheme();
  const titleId = useId();
  const sweep = sweepColor ?? tokensFor(theme.palette.mode).accent;
  const sweepVar = `var(--nm-mark-sweep, ${sweep})`;
  return (
    <Box
      component="svg"
      viewBox="0 0 64 64"
      width={size}
      height={size}
      fill="none"
      stroke="currentColor"
      strokeWidth={4}
      strokeLinecap="round"
      strokeLinejoin="round"
      focusable="false"
      role={title ? 'img' : undefined}
      aria-hidden={title ? undefined : true}
      aria-labelledby={title ? titleId : undefined}
      data-testid={testId}
      sx={[
        { color: 'primary.main', flexShrink: 0, display: 'block' },
        ...(Array.isArray(sx) ? sx : [sx]),
      ]}
    >
      {title && <title id={titleId}>{title}</title>}
      <path d="M32 8A24 24 0 1 1 15 15" />
      <path d="M32 19A13 13 0 1 1 22.8 22.8" opacity=".5" />
      <path
        d="M32 32 32 8A24 24 0 0 1 52.8 20z"
        stroke="none"
        opacity=".22"
        style={{ fill: sweepVar }}
        data-part="sweep-fill"
      />
      <path d="M32 32 52 20" style={{ stroke: sweepVar }} data-part="sweep" />
      <circle cx="45" cy="42" r="4.5" fill="currentColor" stroke="none" />
      <circle cx="21" cy="27" r="3" fill="currentColor" stroke="none" opacity=".6" />
    </Box>
  );
};

export default BrandMark;
