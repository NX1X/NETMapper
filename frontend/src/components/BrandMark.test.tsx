// Tests for BrandMark (the inline NETMapper mark) and OrgLogo (org logo with
// the mark as default and fallback).

import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ThemeProvider, createTheme } from '@mui/material';
import { BrandMark } from './BrandMark';
import { OrgLogo } from './OrgLogo';
import { getTheme } from '../theme';

// Geometry of brand/mark.svg. The website's mark uses the same values.
const MARK_PATHS = [
  'M32 8A24 24 0 1 1 15 15',
  'M32 19A13 13 0 1 1 22.8 22.8',
  'M32 32 32 8A24 24 0 0 1 52.8 20z',
  'M32 32 52 20',
];

describe('<BrandMark />', () => {
  it('renders the mark geometry as a decorative SVG by default', () => {
    render(<BrandMark data-testid="mark" />);
    const svg = screen.getByTestId('mark');
    expect(svg.tagName.toLowerCase()).toBe('svg');
    expect(svg).toHaveAttribute('viewBox', '0 0 64 64');
    expect(svg).toHaveAttribute('aria-hidden', 'true');
    expect(svg).toHaveAttribute('width', '32');
    const paths = Array.from(svg.querySelectorAll('path')).map((p) => p.getAttribute('d'));
    expect(paths).toEqual(MARK_PATHS);
    expect(svg.querySelectorAll('circle')).toHaveLength(2);
  });

  it('has an accessible name when a title is given', () => {
    render(<BrandMark title="NETMapper" size={20} />);
    const svg = screen.getByRole('img', { name: 'NETMapper' });
    expect(svg).not.toHaveAttribute('aria-hidden');
    expect(svg).toHaveAttribute('width', '20');
  });

  it('uses the amber sweep in light mode, behind the CSS variable', () => {
    render(<BrandMark data-testid="mark" />);
    const sweep = screen.getByTestId('mark').querySelector('[data-part="sweep"]');
    expect(sweep?.getAttribute('style')).toContain('var(--nm-mark-sweep, #c77700)');
  });

  it('uses the lighter amber sweep in dark mode', () => {
    render(
      <ThemeProvider theme={createTheme({ palette: { mode: 'dark' } })}>
        <BrandMark data-testid="mark" />
      </ThemeProvider>,
    );
    const fill = screen.getByTestId('mark').querySelector('[data-part="sweep-fill"]');
    expect(fill?.getAttribute('style')).toContain('var(--nm-mark-sweep, #e29a2f)');
  });

  it.each([
    ['light', 'rgb(31, 58, 95)', '#c77700'],
    ['dark', 'rgb(169, 193, 224)', '#e29a2f'],
  ] as const)(
    'in the app theme (%s) the rings are the brand navy and the sweep stays amber',
    (mode, ring, sweep) => {
      // An admin accent must not recolour the logo.
      render(
        <ThemeProvider theme={getTheme(mode, '#2f7d6d')}>
          <BrandMark data-testid="mark" />
        </ThemeProvider>,
      );
      const svg = screen.getByTestId('mark');
      expect(getComputedStyle(svg).color).toBe(ring);
      const line = svg.querySelector('[data-part="sweep"]');
      expect(line?.getAttribute('style')).toContain(`var(--nm-mark-sweep, ${sweep})`);
    },
  );

  it('takes a sweep colour from the prop', () => {
    render(<BrandMark data-testid="mark" sweepColor="#123456" />);
    const sweep = screen.getByTestId('mark').querySelector('[data-part="sweep"]');
    expect(sweep?.getAttribute('style')).toContain('#123456');
  });
});

describe('<OrgLogo />', () => {
  it('shows the NETMapper mark when no org logo is set', () => {
    render(<OrgLogo logoUrl={null} alt="NETMapper" size={32} data-testid="logo" />);
    expect(screen.getByTestId('logo').tagName.toLowerCase()).toBe('svg');
  });

  it('shows the org logo when set, and the mark if it fails to load', () => {
    render(
      <OrgLogo logoUrl="/organization/logo" alt="Acme Corp" size={32} data-testid="logo" />,
    );
    const img = screen.getByAltText('Acme Corp');
    expect(img).toHaveAttribute('src', '/organization/logo');
    fireEvent.error(img);
    expect(screen.queryByAltText('Acme Corp')).not.toBeInTheDocument();
    expect(screen.getByTestId('logo').tagName.toLowerCase()).toBe('svg');
  });
});
