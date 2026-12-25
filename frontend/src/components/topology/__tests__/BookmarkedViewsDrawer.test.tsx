// Tests for BookmarkedViewsDrawer.
//
// The drawer surface is a thin usePreference wrapper: it reads a list of
// bookmarks from the topology_bookmarks preference kind and exposes save /
// load / delete UI on top of it. The tests mock usePreference so we don't
// need the whole PreferencesProvider stack; that hook has its own test
// suite (usePreference.test.ts).

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { BookmarkedViewsDrawer, type BookmarkEntry } from '../BookmarkedViewsDrawer';

// ---------------------------------------------------------------------------
// Mocks
// ---------------------------------------------------------------------------

const mockSetValue = vi.fn();
const mockUsePreferenceState = {
  value: [] as BookmarkEntry[],
  setValue: mockSetValue,
  loading: false,
  error: null as string | null,
};

vi.mock('../../../hooks/usePreference', () => ({
  usePreference: () => mockUsePreferenceState,
}));

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

// TopologyFilters.vlans holds VLAN ids as strings (as parsed from the URL hash).
const baseFilters = { query: '', vlans: [] as string[] };
const baseZoom = 1;
const basePan = { x: 0, y: 0 };

const mkBookmark = (overrides: Partial<BookmarkEntry> = {}): BookmarkEntry => ({
  id: overrides.id ?? 'b1',
  name: overrides.name ?? 'My core',
  filters: overrides.filters ?? { query: 'core', vlans: ['10', '20'] },
  zoom: overrides.zoom ?? 1.5,
  pan: overrides.pan ?? { x: 100, y: 50 },
  savedAt: overrides.savedAt ?? '2026-06-01T10:00:00Z',
});

afterEach(() => {
  vi.clearAllMocks();
  mockUsePreferenceState.value = [];
  mockUsePreferenceState.loading = false;
});

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('<BookmarkedViewsDrawer />', () => {
  it('does not render its Drawer body when open is false', () => {
    render(
      <BookmarkedViewsDrawer
        open={false}
        onClose={vi.fn()}
        currentFilters={baseFilters}
        currentZoom={baseZoom}
        currentPan={basePan}
        onLoad={vi.fn()}
      />
    );
    // MUI Drawer un-mounts its Paper when open=false, so the heading
    // should not be reachable.
    expect(
      screen.queryByRole('heading', { name: /bookmarked views/i })
    ).not.toBeInTheDocument();
  });

  it('renders the "no saved views" empty state when the list is empty', () => {
    render(
      <BookmarkedViewsDrawer
        open
        onClose={vi.fn()}
        currentFilters={baseFilters}
        currentZoom={baseZoom}
        currentPan={basePan}
        onLoad={vi.fn()}
      />
    );
    expect(screen.getByText(/no saved views yet/i)).toBeInTheDocument();
  });

  it('renders each bookmark from the preference value', () => {
    mockUsePreferenceState.value = [
      mkBookmark({ id: 'a', name: 'Alpha' }),
      mkBookmark({ id: 'b', name: 'Beta' }),
    ];
    render(
      <BookmarkedViewsDrawer
        open
        onClose={vi.fn()}
        currentFilters={baseFilters}
        currentZoom={baseZoom}
        currentPan={basePan}
        onLoad={vi.fn()}
      />
    );
    expect(screen.getByText('Alpha')).toBeInTheDocument();
    expect(screen.getByText('Beta')).toBeInTheDocument();
  });

  it('renders skeleton placeholders while the preference is loading', () => {
    mockUsePreferenceState.loading = true;
    render(
      <BookmarkedViewsDrawer
        open
        onClose={vi.fn()}
        currentFilters={baseFilters}
        currentZoom={baseZoom}
        currentPan={basePan}
        onLoad={vi.fn()}
      />
    );
    // Empty-state text should be hidden while loading.
    expect(screen.queryByText(/no saved views yet/i)).not.toBeInTheDocument();
  });

  it('save button calls setValue with a new bookmark appended', async () => {
    mockUsePreferenceState.value = [];
    const user = userEvent.setup();

    render(
      <BookmarkedViewsDrawer
        open
        onClose={vi.fn()}
        currentFilters={{ query: 'core', vlans: ['10'] }}
        currentZoom={1.2}
        currentPan={{ x: 12, y: 34 }}
        onLoad={vi.fn()}
      />
    );

    await user.type(screen.getByLabelText(/bookmark name/i), 'my-view');
    await user.click(screen.getByLabelText(/save bookmark/i));

    await waitFor(() => expect(mockSetValue).toHaveBeenCalledTimes(1));
    const appended = mockSetValue.mock.calls[0][0] as BookmarkEntry[];
    expect(appended).toHaveLength(1);
    expect(appended[0].name).toBe('my-view');
    expect(appended[0].filters).toEqual({ query: 'core', vlans: ['10'] });
    expect(appended[0].zoom).toBe(1.2);
    expect(appended[0].pan).toEqual({ x: 12, y: 34 });
  });

  it('save button uses a placeholder name when the input is empty', async () => {
    mockUsePreferenceState.value = [];
    const user = userEvent.setup();

    render(
      <BookmarkedViewsDrawer
        open
        onClose={vi.fn()}
        currentFilters={baseFilters}
        currentZoom={baseZoom}
        currentPan={basePan}
        onLoad={vi.fn()}
      />
    );

    await user.click(screen.getByLabelText(/save bookmark/i));
    const appended = mockSetValue.mock.calls[0][0] as BookmarkEntry[];
    expect(appended[0].name).toMatch(/^View /);
  });

  it('pressing Enter in the name field submits the save', async () => {
    mockUsePreferenceState.value = [];
    const user = userEvent.setup();

    render(
      <BookmarkedViewsDrawer
        open
        onClose={vi.fn()}
        currentFilters={baseFilters}
        currentZoom={baseZoom}
        currentPan={basePan}
        onLoad={vi.fn()}
      />
    );

    const input = screen.getByLabelText(/bookmark name/i);
    await user.type(input, 'enter-save{Enter}');
    await waitFor(() => expect(mockSetValue).toHaveBeenCalledTimes(1));
  });

  it('load button calls onLoad + onClose with the bookmark', async () => {
    mockUsePreferenceState.value = [mkBookmark({ id: 'x', name: 'x-view' })];
    const onLoad = vi.fn();
    const onClose = vi.fn();
    const user = userEvent.setup();

    render(
      <BookmarkedViewsDrawer
        open
        onClose={onClose}
        currentFilters={baseFilters}
        currentZoom={baseZoom}
        currentPan={basePan}
        onLoad={onLoad}
      />
    );

    await user.click(screen.getByLabelText(/load bookmark x-view/i));
    expect(onLoad).toHaveBeenCalledTimes(1);
    expect(onLoad.mock.calls[0][0].id).toBe('x');
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('delete button calls setValue with the target removed', async () => {
    mockUsePreferenceState.value = [
      mkBookmark({ id: 'keep', name: 'keep-me' }),
      mkBookmark({ id: 'drop', name: 'drop-me' }),
    ];
    const user = userEvent.setup();

    render(
      <BookmarkedViewsDrawer
        open
        onClose={vi.fn()}
        currentFilters={baseFilters}
        currentZoom={baseZoom}
        currentPan={basePan}
        onLoad={vi.fn()}
      />
    );

    await user.click(screen.getByLabelText(/delete bookmark drop-me/i));
    const next = mockSetValue.mock.calls[0][0] as BookmarkEntry[];
    expect(next.map((b) => b.id)).toEqual(['keep']);
  });

  it('close button triggers onClose', async () => {
    const onClose = vi.fn();
    const user = userEvent.setup();

    render(
      <BookmarkedViewsDrawer
        open
        onClose={onClose}
        currentFilters={baseFilters}
        currentZoom={baseZoom}
        currentPan={basePan}
        onLoad={vi.fn()}
      />
    );

    await user.click(screen.getByLabelText(/close bookmarks/i));
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
