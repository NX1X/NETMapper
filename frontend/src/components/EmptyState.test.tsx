// Vitest unit tests for EmptyState component.
//
// Coverage targets:
//   1. Renders title always
//   2. Renders description when provided
//   3. Renders action button when action provided, triggers onClick
//   4. Renders custom icon when provided
//   5. Default icon (InboxOutlined) shown when no icon prop
//   6. data-testid="empty-state" is present

import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { EmptyState } from './EmptyState';
import { InboxOutlined as EmptyIcon } from '@mui/icons-material';

describe('<EmptyState />', () => {
  it('renders the title', () => {
    render(<EmptyState title="No items found" />);
    expect(screen.getByText('No items found')).toBeInTheDocument();
  });

  it('renders description when provided', () => {
    render(<EmptyState title="Empty" description="Add a switch to get started." />);
    expect(screen.getByText('Add a switch to get started.')).toBeInTheDocument();
  });

  it('does not render description element when omitted', () => {
    render(<EmptyState title="Empty" />);
    // Only the title Typography should be present; no body2 paragraph.
    const body2Paras = document.querySelectorAll('p.MuiTypography-body2');
    expect(body2Paras.length).toBe(0);
  });

  it('renders action button and triggers onClick', async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();
    render(
      <EmptyState
        title="Empty"
        action={{ label: 'Add item', onClick }}
      />
    );
    const btn = screen.getByRole('button', { name: /add item/i });
    await user.click(btn);
    expect(onClick).toHaveBeenCalledTimes(1);
  });

  it('does not render a button when action is omitted', () => {
    render(<EmptyState title="Empty" />);
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it('renders a custom icon when provided', () => {
    render(<EmptyState title="Empty" icon={<EmptyIcon data-testid="custom-icon" />} />);
    expect(screen.getByTestId('custom-icon')).toBeInTheDocument();
  });

  it('has data-testid="empty-state"', () => {
    render(<EmptyState title="Test" />);
    expect(screen.getByTestId('empty-state')).toBeInTheDocument();
  });
});
