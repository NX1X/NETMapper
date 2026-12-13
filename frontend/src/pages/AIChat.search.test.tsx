// Integration tests for AIChat search input + pin features.
//
// Coverage:
//   1. Search input renders above the conversation list rail (desktop).
//   2. Typing into search triggers debounced aiChatApi.search.
//   3. Search hits appear in the dropdown.
//   4. Selecting a hit calls selectConversation (aiChatApi.get).
//   5. Pin button renders on each conversation row.

import { render, screen, act, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi, afterEach, beforeEach } from 'vitest';
import { ToastProvider } from '../components/ToastProvider';
import type { AIConversationResponse, AISearchHit, AIConversationDetailResponse } from '../types';

// Force window.matchMedia to always return true so useMediaQuery() returns
// true (desktop breakpoint) and ConversationRail renders.
Object.defineProperty(window, 'matchMedia', {
  writable: true,
  value: vi.fn().mockImplementation((query: string) => ({
    matches: true,
    media: query,
    onchange: null,
    addListener: vi.fn(),
    removeListener: vi.fn(),
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    dispatchEvent: vi.fn(),
  })),
});

// ---------------------------------------------------------------------------
// Mock the api module
// ---------------------------------------------------------------------------
const { mockList, mockSearch, mockGet, mockPin, mockUnpin, mockAiConfigList } = vi.hoisted(
  () => ({
    mockList: vi.fn(),
    mockSearch: vi.fn(),
    mockGet: vi.fn(),
    mockPin: vi.fn(),
    mockUnpin: vi.fn(),
    mockAiConfigList: vi.fn(),
  }),
);

vi.mock('../services/api', () => ({
  aiChatApi: {
    list: mockList,
    search: mockSearch,
    get: mockGet,
    pin: mockPin,
    unpin: mockUnpin,
    create: vi.fn(),
    delete: vi.fn(),
    postMessage: vi.fn(),
  },
  aiConfigApi: {
    list: mockAiConfigList,
  },
  // AiPromptInsertMenu uses this - mock to prevent unhandled errors.
  aiPromptTemplateApi: {
    list: vi.fn().mockResolvedValue([]),
  },
}));

// Stub handoff so takePendingAiQuery doesn't interfere.
vi.mock('../services/aiHandoff', () => ({
  setPendingAiQuery: vi.fn(),
  takePendingAiQuery: vi.fn().mockReturnValue(null),
}));

// Stub page-tour hooks so the tour overlay doesn't mount.
vi.mock('../hooks/usePageTours', () => ({
  getTourForPage: vi.fn().mockReturnValue([]),
  isTourSeen: vi.fn().mockReturnValue(true),
}));

import { AIChat } from './AIChat';

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------
const CONV_1: AIConversationResponse = {
  id: 1,
  user_id: 1,
  title: 'Network audit',
  provider: 'openai',
  model: 'gpt-4o',
  created_at: '2026-06-01T00:00:00Z',
  updated_at: '2026-06-01T12:00:00Z',
  message_count: 2,
  pinned_at: null,
};

const CONV_2: AIConversationResponse = {
  id: 2,
  user_id: 1,
  title: 'VLAN check',
  provider: 'anthropic',
  model: 'claude-3-haiku',
  created_at: '2026-06-02T00:00:00Z',
  updated_at: '2026-06-02T12:00:00Z',
  message_count: 5,
  pinned_at: '2026-06-17T08:00:00Z',
};

const CONV_DETAIL: AIConversationDetailResponse = {
  ...CONV_1,
  messages: [],
};

const SEARCH_HITS: AISearchHit[] = [
  {
    conversation_id: 1,
    conversation_title: 'Network audit',
    snippet: 'How many devices on VLAN 10?',
    matched_in: 'message',
    message_id: 99,
    occurred_at: '2026-06-01T11:00:00Z',
  },
];

// ---------------------------------------------------------------------------
// Setup
// ---------------------------------------------------------------------------
beforeEach(() => {
  mockList.mockResolvedValue([CONV_2, CONV_1]); // pinned first
  mockSearch.mockResolvedValue(SEARCH_HITS);
  mockGet.mockResolvedValue(CONV_DETAIL);
  mockAiConfigList.mockResolvedValue([]);
  // Use fake timers but advance microtasks so Promises still resolve.
  vi.useFakeTimers({ shouldAdvanceTime: true });
});

afterEach(() => {
  vi.runOnlyPendingTimers();
  vi.useRealTimers();
  vi.clearAllMocks();
});

function renderAIChat() {
  return render(
    <ToastProvider>
      <AIChat />
    </ToastProvider>,
  );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
describe('AIChat - search', () => {
  it('renders the search input above the conversation list', async () => {
    renderAIChat();
    await waitFor(() => expect(screen.getByRole('textbox', { name: /search ai conversations/i })).toBeInTheDocument());
  });

  it('calls aiChatApi.search after debounce when user types in search input', async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderAIChat();
    // Wait for conversations to load.
    await waitFor(() => expect(screen.getByRole('textbox', { name: /search ai conversations/i })).toBeInTheDocument());

    const searchInput = screen.getByRole('textbox', { name: /search ai conversations/i });
    await user.type(searchInput, 'audit');
    // Fire debounce timer.
    act(() => vi.advanceTimersByTime(300));
    await waitFor(() => expect(mockSearch).toHaveBeenCalledWith('audit', 20));
  });

  it('shows search result hit in the dropdown after search completes', async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderAIChat();
    await waitFor(() => expect(screen.getByRole('textbox', { name: /search ai conversations/i })).toBeInTheDocument());

    const searchInput = screen.getByRole('textbox', { name: /search ai conversations/i });
    await user.type(searchInput, 'audit');
    act(() => vi.advanceTimersByTime(300));
    // The AIChatSearchInput calls onSearch which updates searchHits prop on next render.
    // In our integration test the search handler calls the mock immediately.
    await waitFor(() =>
      expect(screen.getByText('Network audit')).toBeInTheDocument()
    );
  });

  it('calls aiChatApi.get when user selects a search hit', async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderAIChat();
    await waitFor(() => expect(screen.getByRole('textbox', { name: /search ai conversations/i })).toBeInTheDocument());

    const searchInput = screen.getByRole('textbox', { name: /search ai conversations/i });
    await user.type(searchInput, 'audit');
    act(() => vi.advanceTimersByTime(300));

    await waitFor(() => expect(screen.getByText('Network audit')).toBeInTheDocument());

    const hitBtn = screen.getByRole('button', { name: /go to conversation: network audit/i });
    await user.click(hitBtn);
    await waitFor(() => expect(mockGet).toHaveBeenCalledWith(1));
  });
});

describe('AIChat - pin', () => {
  it('renders a pin button for each conversation in the rail', async () => {
    renderAIChat();
    // Wait for conversation list to render.
    await waitFor(() => expect(screen.getByText('Network audit')).toBeInTheDocument());
    // Should have pin buttons (one per conversation).
    const pinBtns = screen.getAllByRole('button', { name: /^(pin|unpin) conversation$/i });
    expect(pinBtns.length).toBeGreaterThanOrEqual(1);
  });

  it('shows "Pinned" section label when a pinned conversation exists', async () => {
    renderAIChat();
    await waitFor(() => expect(screen.getByText('VLAN check')).toBeInTheDocument());
    expect(screen.getByText('Pinned')).toBeInTheDocument();
  });

  it('shows "Recent" section label when both pinned and unpinned conversations exist', async () => {
    renderAIChat();
    await waitFor(() => expect(screen.getByText('Network audit')).toBeInTheDocument());
    expect(screen.getByText('Recent')).toBeInTheDocument();
  });
});
