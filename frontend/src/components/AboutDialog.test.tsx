// Vitest unit tests for the Core AboutDialog. Asserted against the empty
// edition manifest, whether or not an edition module is present on disk.
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

vi.mock('@netmapper/extension-ui', async () => await import('../extensions/extension-ui-stub'));

import { AboutDialog } from './AboutDialog';
import { RELATED_PROJECTS } from '../branding';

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

  it('lists the planned related projects as safe external links', () => {
    render(<AboutDialog open onClose={vi.fn()} />);
    expect(screen.getByText('Related projects')).toBeInTheDocument();
    for (const project of RELATED_PROJECTS) {
      const link = screen.getByRole('link', { name: project.name });
      expect(link).toHaveAttribute('href', project.url);
      expect(link).toHaveAttribute('target', '_blank');
      expect(link).toHaveAttribute('rel', 'noopener noreferrer');
      expect(screen.getByText(project.description)).toBeInTheDocument();
    }
    expect(RELATED_PROJECTS.map((p) => p.url)).toEqual([
      'https://github.com/NX1X/netmapper-cli',
      'https://github.com/NX1X/netmapper-extension-sdk',
      'https://github.com/NX1X/netmapper-catalog',
    ]);
    expect(screen.getAllByText('planned')).toHaveLength(3);
  });

  it('renders nothing when closed', () => {
    render(<AboutDialog open={false} onClose={vi.fn()} />);
    expect(screen.queryByText(/about netmapper/i)).not.toBeInTheDocument();
  });
});
