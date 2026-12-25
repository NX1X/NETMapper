// Tests for CommandPalette - AI passthrough additions.
// Checks that typing "? query" shows the "Ask AI:" entry as the only result.

import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi, beforeEach } from 'vitest';
import { CommandPalette } from './CommandPalette';
import * as aiHandoff from '../services/aiHandoff';
import { ADMIN, VIEWER, asUser } from '../test/permissions';

// Stub aiHandoff so we can spy on setPendingAiQuery without side effects
// leaking into other tests.
vi.mock('../services/aiHandoff', () => ({
  setPendingAiQuery: vi.fn(),
  takePendingAiQuery: vi.fn().mockReturnValue(null),
}));

afterEach(() => {
  vi.clearAllMocks();
});

const defaultProps = {
  open: true,
  onClose: vi.fn(),
  onNavigate: vi.fn(),
  onTriggerScan: vi.fn(),
  onToggleTheme: vi.fn(),
  onLogout: vi.fn(),
  userRole: 'admin',
};

describe('<CommandPalette /> - AI passthrough', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('shows "Ask AI:" entry when query starts with ?', async () => {
    const user = userEvent.setup();
    render(<CommandPalette {...defaultProps} />);

    const input = screen.getByRole('textbox', { name: /command palette search/i });
    await user.type(input, '? where is the topology page');

    // Only the AI entry should be visible - no other list items.
    const items = screen.getAllByRole('button', { name: /ask ai/i });
    expect(items.length).toBeGreaterThan(0);
    expect(screen.queryByText('Dashboard')).not.toBeInTheDocument();
    expect(screen.queryByText('Devices')).not.toBeInTheDocument();
  });

  it('shows "Ask AI:" entry when query starts with ai:', async () => {
    const user = userEvent.setup();
    render(<CommandPalette {...defaultProps} />);

    const input = screen.getByRole('textbox', { name: /command palette search/i });
    await user.type(input, 'ai: how many switches');

    const items = screen.getAllByRole('button', { name: /ask ai/i });
    expect(items.length).toBeGreaterThan(0);
    expect(screen.queryByText('Dashboard')).not.toBeInTheDocument();
  });

  it('is case-insensitive for AI: prefix', async () => {
    const user = userEvent.setup();
    render(<CommandPalette {...defaultProps} />);

    const input = screen.getByRole('textbox', { name: /command palette search/i });
    await user.type(input, 'AI:what is the VLAN');

    const items = screen.getAllByRole('button', { name: /ask ai/i });
    expect(items.length).toBeGreaterThan(0);
  });

  it('calls setPendingAiQuery and onNavigate when AI entry is clicked', async () => {
    const user = userEvent.setup();
    const onNavigate = vi.fn();
    const onClose = vi.fn();
    render(<CommandPalette {...defaultProps} onNavigate={onNavigate} onClose={onClose} />);

    const input = screen.getByRole('textbox', { name: /command palette search/i });
    await user.type(input, '? which switches are down');

    const aiButton = screen.getByRole('button', { name: /ask ai/i });
    await user.click(aiButton);

    expect(aiHandoff.setPendingAiQuery).toHaveBeenCalledWith('which switches are down');
    expect(onNavigate).toHaveBeenCalledWith('ai-chat');
    expect(onClose).toHaveBeenCalled();
  });

  it('does not show AI entry for plain search queries', async () => {
    const user = userEvent.setup();
    render(<CommandPalette {...defaultProps} />);

    const input = screen.getByRole('textbox', { name: /command palette search/i });
    await user.type(input, 'topology');

    // Normal results visible, no "Ask AI" item.
    expect(screen.getByText('Topology')).toBeInTheDocument();
    expect(screen.queryByText(/ask ai/i)).not.toBeInTheDocument();
  });

  it('strips leading whitespace from question when setting pending query', async () => {
    const user = userEvent.setup();
    const onNavigate = vi.fn();
    const onClose = vi.fn();
    render(<CommandPalette {...defaultProps} onNavigate={onNavigate} onClose={onClose} />);

    const input = screen.getByRole('textbox', { name: /command palette search/i });
    await user.type(input, '?   spaced question');

    const aiButton = screen.getByRole('button', { name: /ask ai/i });
    await user.click(aiButton);

    expect(aiHandoff.setPendingAiQuery).toHaveBeenCalledWith('spaced question');
  });
});

describe('<CommandPalette /> - permissions', () => {
  it('hides Run scan now and AI Chat from a viewer', async () => {
    const user = userEvent.setup();
    render(<CommandPalette {...defaultProps} userRole="viewer" />, { wrapper: asUser(VIEWER) });

    expect(screen.queryByText('Run scan now')).not.toBeInTheDocument();
    expect(screen.queryByText('AI Chat')).not.toBeInTheDocument();
    expect(screen.getByText('Devices')).toBeInTheDocument();

    // The "?" prefix does not offer AI to a user without ai:query.
    const input = screen.getByRole('textbox', { name: /command palette search/i });
    await user.type(input, '? which switches are down');
    expect(screen.queryByRole('button', { name: /ask ai/i })).not.toBeInTheDocument();
  });

  it('shows Run scan now and AI Chat to an admin', () => {
    render(<CommandPalette {...defaultProps} />, { wrapper: asUser(ADMIN) });
    expect(screen.getByText('Run scan now')).toBeInTheDocument();
    expect(screen.getByText('AI Chat')).toBeInTheDocument();
  });
});
