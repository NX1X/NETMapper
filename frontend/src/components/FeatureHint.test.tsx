// FeatureHint: the "?" card next to a page title.

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { FeatureHint } from './FeatureHint';
import { FEATURE_HINTS } from '../data/page-help';

describe('<FeatureHint />', () => {
  it('has an accessible button and starts closed', () => {
    render(<FeatureHint hint="switches" />);
    const button = screen.getByRole('button', { name: 'About this page' });
    expect(button).toHaveAttribute('aria-expanded', 'false');
    expect(button).toHaveAttribute('aria-haspopup', 'dialog');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('takes a feature name as the accessible name', () => {
    render(<FeatureHint hint="ssh-host-keys" label="About SSH host keys" />);
    expect(screen.getByRole('button', { name: 'About SSH host keys' })).toBeInTheDocument();
  });

  it('opens a card with the text, the guide and troubleshooting links', async () => {
    const user = userEvent.setup();
    render(<FeatureHint hint="ssh-host-keys" />);
    const button = screen.getByRole('button', { name: 'About this page' });
    await user.click(button);

    const card = await screen.findByRole('dialog', { name: 'SSH host keys' });
    expect(button).toHaveAttribute('aria-expanded', 'true');
    expect(button).toHaveAttribute('aria-controls', card.id);
    expect(card).toHaveTextContent(FEATURE_HINTS['ssh-host-keys'].text);

    const guide = screen.getByRole('link', { name: 'Read the guide: SSH host keys' });
    expect(guide).toHaveAttribute('href', '#/docs?path=admin%2Fssh-host-keys.md');
    const trouble = screen.getByRole('link', { name: 'Troubleshooting' });
    expect(trouble).toHaveAttribute(
      'href',
      '#/docs?path=troubleshooting%2Ftop-20.md&section=21-scan-fails-ssh-host-key-changed-or-not-trusted'
    );
    // In-app guides: same tab, no website URL.
    expect(guide).not.toHaveAttribute('target');
    expect(guide.getAttribute('href')).not.toMatch(/^https?:/);
  });

  it('closes on Escape and returns focus to the button', async () => {
    const user = userEvent.setup();
    render(<FeatureHint hint="dashboard" />);
    const button = screen.getByRole('button', { name: 'About this page' });
    await user.click(button);
    await screen.findByRole('dialog');

    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(button).toHaveAttribute('aria-expanded', 'false');
    await waitFor(() => expect(button).toHaveFocus());
  });

  it('opens from the keyboard', async () => {
    const user = userEvent.setup();
    render(<FeatureHint hint="tools" />);
    await user.tab();
    expect(screen.getByRole('button', { name: 'About this page' })).toHaveFocus();
    await user.keyboard('{Enter}');
    expect(await screen.findByRole('dialog', { name: 'Network tools' })).toBeInTheDocument();
  });

  it('closes when a guide link is followed', async () => {
    const user = userEvent.setup();
    render(<FeatureHint hint="devices" />);
    await user.click(screen.getByRole('button', { name: 'About this page' }));
    await user.click(await screen.findByRole('link', { name: 'Read the guide: Devices' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });
});
