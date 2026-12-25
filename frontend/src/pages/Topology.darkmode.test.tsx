// The topology node used a hardcoded white background while its label text
// inherited the theme, so in dark mode every switch rendered white-on-white
// and the graph was unreadable. These pin the background and the text colour
// to the theme instead.

import type { ComponentProps } from 'react';
import { render, screen } from '@testing-library/react';
import { ThemeProvider } from '@mui/material';
import { describe, expect, it } from 'vitest';
import { ReactFlowProvider } from 'reactflow';
import { getTheme } from '../theme';
import { SwitchNode } from '../components/topology/TopologyNodes';

function renderNode(mode: 'light' | 'dark', data: Record<string, unknown> = {}) {
  const theme = getTheme(mode);
  const props = {
    id: 'n1',
    data: { label: 'core-sw-01', color: '#4caf50', ...data },
    selected: false,
    type: 'switchNode',
    dragging: false,
    isConnectable: false,
    xPos: 0,
    yPos: 0,
    zIndex: 0,
  } as unknown as ComponentProps<typeof SwitchNode>;
  const { container } = render(
    <ThemeProvider theme={theme}>
      <ReactFlowProvider>
        <SwitchNode {...props} />
      </ReactFlowProvider>
    </ThemeProvider>,
  );
  return { container, theme };
}

describe('SwitchNode colours follow the theme', () => {
  it('uses the paper background in dark mode, not white', () => {
    const { container, theme } = renderNode('dark');
    const card = container.querySelector('div');
    const bg = getComputedStyle(card as Element).backgroundColor;
    expect(bg).not.toBe('rgb(255, 255, 255)');
    expect(theme.palette.background.paper).not.toBe('#fff');
  });

  it('still renders the switch name in dark mode', () => {
    renderNode('dark');
    expect(screen.getByText('core-sw-01')).toBeTruthy();
  });

  it('lets an explicit heatmap colour win over the theme', () => {
    const { container } = renderNode('dark', { heatmapColor: '#ff0000' });
    const card = container.querySelector('div');
    expect(getComputedStyle(card as Element).backgroundColor).toBe('rgb(255, 0, 0)');
  });
});

// ok and down have the same luminance in the Field Notebook palette, so the
// ring colour alone does not tell a fresh switch from a stale one. Each
// bucket must also differ by ring line style and carry a labelled icon.
describe('SwitchNode freshness has a second cue', () => {
  const cases = [
    { freshness: 'fresh', ring: 'solid', label: /less than 1 hour/i },
    { freshness: 'aging', ring: 'dashed', label: /1 to 24 hours/i },
    { freshness: 'stale', ring: 'dotted', label: /more than 24 hours/i },
    { freshness: 'never', ring: 'dotted', label: /never scanned/i },
  ] as const;

  for (const mode of ['light', 'dark'] as const) {
    for (const c of cases) {
      it(`${mode}: ${c.freshness} draws a ${c.ring} ring and a labelled icon`, () => {
        const { container } = renderNode(mode, { freshness: c.freshness });
        const card = container.querySelector('[data-freshness]') as HTMLElement;
        expect(card.dataset.freshness).toBe(c.freshness);
        expect(getComputedStyle(card).borderStyle).toBe(c.ring);
        expect(screen.getByTestId(`freshness-icon-${c.freshness}`)).toBeTruthy();
        expect(screen.getByRole('img', { name: c.label })).toBeTruthy();
      });
    }
  }
});
