// Tests for TopologyMiniMap placement and its show / hide toggle.
//
// The mini-map sits in the top-right corner of the canvas: in the bottom-
// right corner it covered the last node of the widest (bottom) tree row
// and the heatmap legend.

import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ThemeProvider } from '@mui/material';
import { ReactFlowProvider } from 'reactflow';
import { describe, expect, it } from 'vitest';
import { getTheme } from '../../../theme';
import { TopologyMiniMap } from '../MiniMap';

function renderMiniMap() {
  return render(
    <ThemeProvider theme={getTheme('light')}>
      <ReactFlowProvider>
        <TopologyMiniMap />
      </ReactFlowProvider>
    </ThemeProvider>,
  );
}

describe('TopologyMiniMap', () => {
  it('renders in the top-right corner, away from the bottom tree row', () => {
    renderMiniMap();
    const minimap = screen.getByTestId('rf__minimap');
    expect(minimap).toHaveClass('top');
    expect(minimap).toHaveClass('right');
    expect(minimap).not.toHaveClass('bottom');
    expect(minimap.style.top).toBe('10px');
    expect(minimap.style.bottom).toBe('');
  });

  it('hides and shows again with the toggle button', async () => {
    const user = userEvent.setup();
    renderMiniMap();
    await user.click(screen.getByRole('button', { name: 'hide mini-map' }));
    expect(screen.queryByTestId('rf__minimap')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'show mini-map' }));
    expect(screen.getByTestId('rf__minimap')).toBeInTheDocument();
  });
});
