// Tests for CommandPalette: AI passthrough, permissions, keyboard flow,
// grouping, inventory search (debounce, stale requests), recent items.

import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi, beforeEach } from 'vitest';
import { CommandPalette } from './CommandPalette';
import * as aiHandoff from '../services/aiHandoff';
import { searchApi, type SearchHit } from '../services/searchApi';
import { takeAddSwitchRequest } from '../services/paletteHandoff';
import { setDensityUser, getDensity } from '../services/densityStore';
import { ADMIN, OPERATOR, VIEWER, asUser } from '../test/permissions';
import { MONO_CLASS } from '../theme/tokens';

// Stub aiHandoff so we can spy on setPendingAiQuery without side effects
// leaking into other tests.
vi.mock('../services/aiHandoff', () => ({
  setPendingAiQuery: vi.fn(),
  takePendingAiQuery: vi.fn().mockReturnValue(null),
}));

vi.mock('../services/searchApi', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../services/searchApi')>();
  return { ...actual, searchApi: { search: vi.fn() } };
});

const searchMock = vi.mocked(searchApi.search);

afterEach(() => {
  vi.clearAllMocks();
  setDensityUser(null);
});

beforeEach(() => {
  searchMock.mockResolvedValue({ query: '', results: [] });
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

const hit = (over: Partial<SearchHit>): SearchHit => ({
  type: 'switch',
  id: 1,
  label: 'core-sw-01',
  detail: null,
  switch_id: 1,
  vlan: null,
  ip_address: null,
  mac_address: null,
  severity: null,
  ...over,
});

const input = () => screen.getByRole('combobox', { name: /command palette search/i });

describe('<CommandPalette /> - AI passthrough', () => {
  it('shows "Ask AI:" entry when query starts with ?', async () => {
    const user = userEvent.setup();
    render(<CommandPalette {...defaultProps} />);

    await user.type(input(), '? where is the topology page');

    // Only the AI entry should be visible - no other list items.
    expect(screen.getAllByRole('option')).toHaveLength(1);
    expect(screen.getByRole('option', { name: /ask ai/i })).toBeInTheDocument();
    expect(screen.queryByText('Dashboard')).not.toBeInTheDocument();
    expect(searchMock).not.toHaveBeenCalled();
  });

  it('shows "Ask AI:" entry when query starts with ai:', async () => {
    const user = userEvent.setup();
    render(<CommandPalette {...defaultProps} />);
    await user.type(input(), 'ai: how many switches');
    expect(screen.getByRole('option', { name: /ask ai/i })).toBeInTheDocument();
    expect(screen.queryByText('Dashboard')).not.toBeInTheDocument();
  });

  it('is case-insensitive for AI: prefix', async () => {
    const user = userEvent.setup();
    render(<CommandPalette {...defaultProps} />);
    await user.type(input(), 'AI:what is the VLAN');
    expect(screen.getByRole('option', { name: /ask ai/i })).toBeInTheDocument();
  });

  it('calls setPendingAiQuery and onNavigate when AI entry is clicked', async () => {
    const user = userEvent.setup();
    const onNavigate = vi.fn();
    const onClose = vi.fn();
    render(<CommandPalette {...defaultProps} onNavigate={onNavigate} onClose={onClose} />);

    await user.type(input(), '? which switches are down');
    await user.click(screen.getByRole('option', { name: /ask ai/i }));

    expect(aiHandoff.setPendingAiQuery).toHaveBeenCalledWith('which switches are down');
    expect(onNavigate).toHaveBeenCalledWith('ai-chat');
    expect(onClose).toHaveBeenCalled();
  });

  it('does not show AI entry for plain search queries', async () => {
    const user = userEvent.setup();
    render(<CommandPalette {...defaultProps} />);
    await user.type(input(), 'topology');
    expect(screen.getByText('Topology')).toBeInTheDocument();
    expect(screen.queryByText(/ask ai/i)).not.toBeInTheDocument();
  });

  it('strips leading whitespace from question when setting pending query', async () => {
    const user = userEvent.setup();
    render(<CommandPalette {...defaultProps} />);
    await user.type(input(), '?   spaced question');
    await user.keyboard('{Enter}');
    expect(aiHandoff.setPendingAiQuery).toHaveBeenCalledWith('spaced question');
  });
});

describe('<CommandPalette /> - permissions', () => {
  it('hides Run scan now, Add switch and AI Chat from a viewer', async () => {
    const user = userEvent.setup();
    render(<CommandPalette {...defaultProps} userRole="viewer" />, { wrapper: asUser(VIEWER) });

    expect(screen.queryByText('Run scan now')).not.toBeInTheDocument();
    expect(screen.queryByText('Add switch')).not.toBeInTheDocument();
    expect(screen.queryByText('AI Chat')).not.toBeInTheDocument();
    expect(screen.queryByText('Log settings')).not.toBeInTheDocument();
    expect(screen.getByText('Devices')).toBeInTheDocument();

    // The "?" prefix does not offer AI to a user without ai:query.
    await user.type(input(), '? which switches are down');
    expect(screen.queryByRole('option', { name: /ask ai/i })).not.toBeInTheDocument();
  });

  it('shows Add switch and Run scan now to an operator, but no admin pages', () => {
    render(<CommandPalette {...defaultProps} userRole="operator" />, {
      wrapper: asUser(OPERATOR),
    });
    expect(screen.getByText('Run scan now')).toBeInTheDocument();
    expect(screen.getByText('Add switch')).toBeInTheDocument();
    expect(screen.queryByText('Admin')).not.toBeInTheDocument();
  });

  it('shows Run scan now, AI Chat and admin settings to an admin', () => {
    render(<CommandPalette {...defaultProps} />, { wrapper: asUser(ADMIN) });
    expect(screen.getByText('Run scan now')).toBeInTheDocument();
    expect(screen.getByText('AI Chat')).toBeInTheDocument();
    expect(screen.getByText('Log settings')).toBeInTheDocument();
  });

  it('does not search the inventory without any read permission', async () => {
    const user = userEvent.setup();
    const none = { role: 'custom', is_superuser: false, permissions: [] };
    render(<CommandPalette {...defaultProps} userRole="custom" />, { wrapper: asUser(none) });
    await user.type(input(), 'core');
    await new Promise((r) => setTimeout(r, 350));
    expect(searchMock).not.toHaveBeenCalled();
  });
});

describe('<CommandPalette /> - combobox and keyboard', () => {
  it('uses the combobox and listbox pattern', () => {
    render(<CommandPalette {...defaultProps} />);
    const box = input();
    const listbox = screen.getByRole('listbox', { name: 'Results' });
    expect(box).toHaveAttribute('aria-controls', listbox.id);
    expect(box).toHaveAttribute('aria-expanded', 'true');
    // The first option is active.
    const first = screen.getAllByRole('option')[0];
    expect(box).toHaveAttribute('aria-activedescendant', first.id);
    expect(first).toHaveAttribute('aria-selected', 'true');
  });

  it('groups actions, pages and settings under labelled groups', () => {
    render(<CommandPalette {...defaultProps} />);
    const groups = screen.getAllByRole('group');
    const names = groups.map((g) => g.getAttribute('aria-labelledby'))
      .map((id) => document.getElementById(id!)?.textContent);
    expect(names).toEqual(['Actions', 'Pages', 'Settings']);
    const actions = screen.getByRole('group', { name: 'Actions' });
    expect(within(actions).getByText('Run scan now')).toBeInTheDocument();
    const pages = screen.getByRole('group', { name: 'Pages' });
    expect(within(pages).getByText('Dashboard')).toBeInTheDocument();
  });

  it('moves with arrow keys, wraps around and runs the active option on Enter', async () => {
    const user = userEvent.setup();
    const onNavigate = vi.fn();
    render(<CommandPalette {...defaultProps} onNavigate={onNavigate} />);

    await user.type(input(), 'devic');
    const options = screen.getAllByRole('option');
    expect(options.map((o) => o.textContent)).toEqual(['Devices']);

    await user.clear(input());
    await user.type(input(), 'dhcp');
    const labels = screen.getAllByRole('option').map((o) => o.textContent);
    expect(labels).toEqual(['DHCP', 'DHCP sources']);

    await user.keyboard('{ArrowDown}');
    expect(input()).toHaveAttribute('aria-activedescendant', screen.getAllByRole('option')[1].id);
    await user.keyboard('{ArrowDown}');
    // Wraps to the first option.
    expect(input()).toHaveAttribute('aria-activedescendant', screen.getAllByRole('option')[0].id);
    await user.keyboard('{ArrowUp}');
    await user.keyboard('{Enter}');
    expect(onNavigate).toHaveBeenCalledWith('dhcp-sources');
  });

  it('closes on Escape', async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    render(<CommandPalette {...defaultProps} onClose={onClose} />);
    await user.type(input(), 'dash');
    await user.keyboard('{Escape}');
    expect(onClose).toHaveBeenCalled();
  });

  it('Add switch asks the Switches page to open its dialog', async () => {
    const user = userEvent.setup();
    const onNavigate = vi.fn();
    render(<CommandPalette {...defaultProps} onNavigate={onNavigate} />);
    await user.type(input(), 'add switch');
    await user.keyboard('{Enter}');
    expect(onNavigate).toHaveBeenCalledWith('switches');
    expect(takeAddSwitchRequest()).toBe(true);
  });

  it('switches table density from the palette', async () => {
    const user = userEvent.setup();
    setDensityUser('alice');
    render(<CommandPalette {...defaultProps} />);
    await user.type(input(), 'compact');
    await user.keyboard('{Enter}');
    expect(getDensity()).toBe('compact');
  });
});

describe('<CommandPalette /> - inventory search', () => {
  it('debounces, then shows hits grouped by type with MAC and IP in mono', async () => {
    const user = userEvent.setup();
    searchMock.mockResolvedValue({
      query: 'aa:bb',
      results: [
        hit({ type: 'switch', id: 3, label: 'core-sw-01', ip_address: '10.0.0.1', switch_id: 3 }),
        hit({
          type: 'device',
          id: 7,
          label: 'printer-2f',
          ip_address: '192.168.10.5',
          mac_address: 'aa:bb:cc:dd:ee:01',
          detail: 'Brother',
          switch_id: 3,
        }),
        hit({ type: 'vlan', id: null, label: 'VLAN 10', vlan: '10', detail: '4 devices' }),
      ],
    });
    render(<CommandPalette {...defaultProps} />);
    await user.type(input(), 'aa:bb');

    // One request for the final text, not one per key.
    const devices = await screen.findByRole('group', { name: 'Devices' });
    expect(searchMock).toHaveBeenCalledTimes(1);
    expect(searchMock.mock.calls[0][0]).toBe('aa:bb');

    const mac = within(devices).getByText('aa:bb:cc:dd:ee:01');
    expect(mac).toHaveClass(MONO_CLASS);
    expect(within(devices).getByText('192.168.10.5')).toHaveClass(MONO_CLASS);
    const switches = screen.getByRole('group', { name: 'Switches' });
    expect(within(switches).getByText('10.0.0.1')).toHaveClass(MONO_CLASS);
    expect(screen.getByRole('group', { name: 'VLANs' })).toBeInTheDocument();
  });

  it('aborts the older request when the text changes', async () => {
    const user = userEvent.setup();
    let firstSignal: AbortSignal | undefined;
    searchMock.mockImplementation((q, signal) => {
      if (q === 'cor') {
        firstSignal = signal;
        return new Promise(() => {});
      }
      return Promise.resolve({ query: q, results: [hit({ label: 'core-sw-01' })] });
    });
    render(<CommandPalette {...defaultProps} />);
    await user.type(input(), 'cor');
    await waitFor(() => expect(searchMock).toHaveBeenCalledTimes(1));
    await user.type(input(), 'e');
    await screen.findByRole('group', { name: 'Switches' });
    expect(firstSignal?.aborted).toBe(true);
  });

  it('does not search for one character', async () => {
    const user = userEvent.setup();
    render(<CommandPalette {...defaultProps} />);
    await user.type(input(), 'c');
    await new Promise((r) => setTimeout(r, 350));
    expect(searchMock).not.toHaveBeenCalled();
  });

  it('opens a switch hit on its detail page', async () => {
    const user = userEvent.setup();
    const onOpenSwitch = vi.fn();
    searchMock.mockResolvedValue({ query: 'core', results: [hit({ id: 3, switch_id: 3 })] });
    render(<CommandPalette {...defaultProps} onOpenSwitch={onOpenSwitch} />);
    await user.type(input(), 'core');
    await screen.findByRole('group', { name: 'Switches' });
    await user.click(screen.getByRole('option', { name: /core-sw-01/ }));
    expect(onOpenSwitch).toHaveBeenCalledWith(3);
  });

  it('opens a VLAN hit on the topology map', async () => {
    const user = userEvent.setup();
    searchMock.mockResolvedValue({
      query: '10',
      results: [hit({ type: 'vlan', id: null, label: 'VLAN 10', vlan: '10' })],
    });
    render(<CommandPalette {...defaultProps} />);
    await user.type(input(), '10');
    await screen.findByRole('group', { name: 'VLANs' });
    await user.keyboard('{Enter}');
    expect(window.location.hash).toBe('#/topology?vlan=10');
  });

  it('says so when the search fails, and keeps pages and actions', async () => {
    const user = userEvent.setup();
    searchMock.mockRejectedValue(new Error('boom'));
    render(<CommandPalette {...defaultProps} />);
    await user.type(input(), 'dashboard');
    expect((await screen.findAllByText(/search is not available/i)).length).toBeGreaterThan(0);
    expect(screen.getByRole('option', { name: 'Dashboard' })).toBeInTheDocument();
  });
});

describe('<CommandPalette /> - recent items', () => {
  it('shows what the user opened last, first, per user', async () => {
    const user = userEvent.setup();
    searchMock.mockResolvedValue({ query: 'core', results: [hit({ id: 3, switch_id: 3 })] });
    const { unmount } = render(
      <CommandPalette {...defaultProps} username="alice" onOpenSwitch={vi.fn()} />,
    );
    await user.type(input(), 'core');
    await screen.findByRole('group', { name: 'Switches' });
    await user.keyboard('{Enter}');
    unmount();

    // Reopen: the switch is in the Recent group, before the actions.
    const second = render(<CommandPalette {...defaultProps} username="alice" />);
    const groups = screen.getAllByRole('group');
    expect(groups[0]).toHaveAccessibleName('Recent');
    expect(within(groups[0]).getByText('core-sw-01')).toBeInTheDocument();
    second.unmount();

    // Another user does not see it.
    render(<CommandPalette {...defaultProps} username="bob" />);
    expect(screen.queryByRole('group', { name: 'Recent' })).not.toBeInTheDocument();
  });

  it('hides a recent hit the user can no longer read', async () => {
    localStorage.setItem(
      'netmapper.palette.recent.carol',
      JSON.stringify([{ kind: 'hit', hit: hit({ type: 'alert', id: 9, label: 'Port down' }) }]),
    );
    const none = { role: 'custom', is_superuser: false, permissions: ['devices:read'] };
    await act(async () => {
      render(<CommandPalette {...defaultProps} username="carol" userRole="custom" />, {
        wrapper: asUser(none),
      });
    });
    expect(screen.queryByText('Port down')).not.toBeInTheDocument();
  });
});
