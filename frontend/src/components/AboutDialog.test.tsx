// Vitest unit tests for the Core AboutDialog. Asserted against the empty
// edition manifest, whether or not an edition module is present on disk.
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

vi.mock('@netmapper/pro', async () => await import('../extensions/pro-stub'));

import { AboutDialog } from './AboutDialog';

describe('<AboutDialog /> (Core)', () => {
  it('renders the title and the AGPL license', () => {
    render(<AboutDialog open onClose={vi.fn()} />);
    expect(screen.getByText(/about netmapper/i)).toBeInTheDocument();
    expect(screen.getByTestId('about-license-name')).toHaveTextContent('AGPL-3.0-only');
  });

  it('has no license status chip or "Manage license" action', () => {
    render(<AboutDialog open onClose={vi.fn()} onNavigate={vi.fn()} />);
    expect(screen.queryByTestId('about-license-chip')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /manage license/i })).not.toBeInTheDocument();
  });

  it('"Close" calls onClose', async () => {
    const onClose = vi.fn();
    render(<AboutDialog open onClose={onClose} />);
    await userEvent.setup().click(screen.getByRole('button', { name: /close/i }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('renders nothing when closed', () => {
    render(<AboutDialog open={false} onClose={vi.fn()} />);
    expect(screen.queryByText(/about netmapper/i)).not.toBeInTheDocument();
  });
});
