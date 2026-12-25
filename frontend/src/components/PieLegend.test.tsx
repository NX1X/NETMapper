import { render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ThemeProvider } from '@mui/material';
import { getTheme } from '../theme';
import { seriesPalette } from '../theme/dataviz';
import { PieLegend } from './PieLegend';

const items = [
  { label: 'Embedded', count: 18 },
  { label: 'Windows', count: 15 },
  { label: 'Linux', count: 7 },
  { label: 'Unknown', count: 0 },
];

describe('<PieLegend />', () => {
  it.each(['light', 'dark'] as const)(
    'lists every slice with its count, share and series colour (%s)',
    (mode) => {
      const colors = seriesPalette(mode);
      render(
        <ThemeProvider theme={getTheme(mode)}>
          <PieLegend label="OS families" items={items} colors={colors} unit="devices" />
        </ThemeProvider>
      );
      const list = screen.getByRole('list', { name: 'OS families' });
      const rows = within(list).getAllByRole('listitem');
      expect(rows).toHaveLength(4);
      expect(rows[0]).toHaveTextContent('Embedded');
      expect(rows[0]).toHaveTextContent('18 devices (45%)');
      expect(rows[2]).toHaveTextContent('7 devices (18%)');
      expect(rows[3]).toHaveTextContent('0 devices (0%)');
      const swatches = screen.getAllByTestId('pie-legend-swatch');
      swatches.forEach((swatch, i) => {
        expect(swatch).toHaveStyle({ backgroundColor: colors[i % colors.length] });
      });
    }
  );

  it('wraps colours when there are more slices than colours', () => {
    const many = Array.from({ length: 3 }, (_, i) => ({ label: `OS ${i}`, count: 1 }));
    render(<PieLegend label="x" items={many} colors={['#111111', '#222222']} />);
    const swatches = screen.getAllByTestId('pie-legend-swatch');
    expect(swatches[2]).toHaveStyle({ backgroundColor: '#111111' });
  });

  it('shows <1% for a tiny share', () => {
    render(
      <PieLegend
        label="x"
        items={[
          { label: 'Big', count: 999 },
          { label: 'Tiny', count: 1 },
        ]}
        colors={['#111111']}
      />
    );
    expect(screen.getByText('Tiny').parentElement).toHaveTextContent('1 (<1%)');
  });
});
