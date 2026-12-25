// Vitest unit tests for EmptyState component.
//
// Coverage targets:
//   1. Title, sentence and data-testid
//   2. Line drawing: default and named, aria-hidden, stroke only
//   3. The one next action: button (onClick) or link (href)
//   4. Custom icon replaces the drawing
//   5. Error variant: alert role, Retry, sanitised message
//   6. Light and dark theme both render

import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ThemeProvider } from '@mui/material';
import { describe, expect, it, vi } from 'vitest';
import { EmptyState } from './EmptyState';
import { InboxOutlined as EmptyIcon } from '@mui/icons-material';
import { getTheme } from '../theme';

describe('<EmptyState />', () => {
  it('renders the title', () => {
    render(<EmptyState title="No items found" />);
    expect(screen.getByText('No items found')).toBeInTheDocument();
  });

  it('renders the title as a paragraph, not a heading', () => {
    render(<EmptyState title="No items found" />);
    expect(screen.queryByRole('heading')).not.toBeInTheDocument();
    expect(screen.getByText('No items found').tagName).toBe('P');
  });

  it('renders description when provided', () => {
    render(<EmptyState title="Empty" description="Add a switch to get started." />);
    expect(screen.getByText('Add a switch to get started.')).toBeInTheDocument();
  });

  it('does not render description element when omitted', () => {
    render(<EmptyState title="Empty" />);
    const body2Paras = document.querySelectorAll('p.MuiTypography-body2');
    expect(body2Paras.length).toBe(0);
  });

  it('shows the notebook drawing by default', () => {
    render(<EmptyState title="Empty" />);
    expect(screen.getByTestId('empty-drawing-notebook')).toBeInTheDocument();
  });

  it('shows the named drawing, hidden from assistive tech and stroke only', () => {
    render(<EmptyState title="Empty" drawing="switch" />);
    const svg = screen.getByTestId('empty-drawing-switch');
    expect(svg).toHaveAttribute('aria-hidden', 'true');
    expect(svg).toHaveAttribute('focusable', 'false');
    expect(svg).toHaveAttribute('fill', 'none');
    // No shape inside the drawing sets a fill of its own.
    expect(svg.querySelectorAll('[fill]:not([fill="none"])').length).toBe(0);
  });

  it('renders action button and triggers onClick', async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();
    render(<EmptyState title="Empty" action={{ label: 'Add item', onClick }} />);
    await user.click(screen.getByRole('button', { name: /add item/i }));
    expect(onClick).toHaveBeenCalledTimes(1);
  });

  it('renders a link action with its href', () => {
    render(<EmptyState title="Empty" action={{ label: 'Go to Switches', href: '#/switches' }} />);
    const link = screen.getByRole('link', { name: 'Go to Switches' });
    expect(link).toHaveAttribute('href', '#/switches');
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it('does not render a button when action is omitted', () => {
    render(<EmptyState title="Empty" />);
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
  });

  it('renders a custom icon instead of the drawing', () => {
    render(<EmptyState title="Empty" icon={<EmptyIcon data-testid="custom-icon" />} />);
    expect(screen.getByTestId('custom-icon')).toBeInTheDocument();
    expect(screen.queryByTestId('empty-drawing-notebook')).not.toBeInTheDocument();
  });

  it('renders a smaller drawing when compact', () => {
    render(<EmptyState title="Empty" drawing="chart" compact />);
    expect(screen.getByTestId('empty-drawing-chart')).toHaveAttribute('width', '72');
  });

  it('has data-testid="empty-state"', () => {
    render(<EmptyState title="Test" />);
    expect(screen.getByTestId('empty-state')).toBeInTheDocument();
  });

  it('error variant: alert role, Retry button, no drawing', async () => {
    const user = userEvent.setup();
    const onRetry = vi.fn();
    render(<EmptyState variant="error" title="Couldn't load" description="Timeout" onRetry={onRetry} />);
    expect(screen.getByRole('alert')).toHaveAttribute('data-testid', 'error-state');
    expect(screen.queryByTestId('empty-drawing-notebook')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Retry' }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it('error variant never shows a stack trace', () => {
    render(<EmptyState variant="error" title="Oops" description={'Error\n    at foo (x.js:1)'} />);
    expect(screen.getByText('An unexpected error occurred. Please try again.')).toBeInTheDocument();
  });

  it.each(['light', 'dark'] as const)('renders under the %s theme', (mode) => {
    render(
      <ThemeProvider theme={getTheme(mode)}>
        <EmptyState title="No switches yet" drawing="switch" action={{ label: 'Add Switch', onClick: () => {} }} />
      </ThemeProvider>
    );
    expect(screen.getByText('No switches yet')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Add Switch' })).toBeInTheDocument();
  });
});
