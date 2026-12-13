// The topology node used a hardcoded white background while its label text
// inherited the theme, so in dark mode every switch rendered white-on-white
// and the graph was unreadable. These pin the background and the text colour
// to the theme instead.

import React from 'react';
import { render, screen } from '@testing-library/react';
import { ThemeProvider } from '@mui/material';
import { describe, expect, it } from 'vitest';
import { ReactFlowProvider } from 'reactflow';
import { getTheme } from '../theme';
import { SwitchNode } from './Topology';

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
  } as never;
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
