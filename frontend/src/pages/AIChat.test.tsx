// AI Chat page tests
// Coverage targets:
//   - Renders empty state when no conversations exist
//   - Lists conversations on mount
//   - Selecting a conversation loads its messages
//   - Posting a message appends user bubble + assistant reply
//   - Send button is disabled while submitting
//   - Provider picker shows only connected providers
//   - Delete confirmation modal appears
//   - "Copy as markdown" copies to clipboard
//   + a few extra interaction cases

import { render, screen, waitFor, act } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../components/ToastProvider';

// Force desktop layout in all tests: jsdom has no matchMedia so we stub it
// to always return matches=true, which makes MUI's useMediaQuery return true
// (i.e. desktop/md breakpoint is considered matched). This ensures the
// ConversationRail (left rail, desktop-only) is rendered in all tests.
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
import { AIChat } from './AIChat';

// ---------------------------------------------------------------------------
// Hoist mock factories so vi.mock can reference them
// ---------------------------------------------------------------------------
const {
  mockAiChatList,
  mockAiChatCreate,
  mockAiChatGet,
  mockAiChatDelete,
  mockAiChatPostMessage,
  mockAiConfigList,
} = vi.hoisted(() => ({
  mockAiChatList: vi.fn(),
  mockAiChatCreate: vi.fn(),
  mockAiChatGet: vi.fn(),
  mockAiChatDelete: vi.fn(),
  mockAiChatPostMessage: vi.fn(),
  mockAiConfigList: vi.fn(),
}));

vi.mock('../services/api', () => ({
  aiChatApi: {
    list: mockAiChatList,
    create: mockAiChatCreate,
    get: mockAiChatGet,
    delete: mockAiChatDelete,
    postMessage: mockAiChatPostMessage,
    search: vi.fn().mockResolvedValue([]),
    pin: vi.fn().mockResolvedValue({}),
    unpin: vi.fn().mockResolvedValue({}),
  },
  aiConfigApi: {
    list: mockAiConfigList,
  },
  // AiPromptInsertMenu uses this api.
  aiPromptTemplateApi: {
    list: vi.fn().mockResolvedValue([]),
  },
}));

// Stub page-tour hooks so tour overlays don't mount.
vi.mock('../hooks/usePageTours', () => ({
  getTourForPage: vi.fn().mockReturnValue([]),
  isTourSeen: vi.fn().mockReturnValue(true),
}));

// Stub handoff so takePendingAiQuery doesn't interfere.
vi.mock('../services/aiHandoff', () => ({
  setPendingAiQuery: vi.fn(),
  takePendingAiQuery: vi.fn().mockReturnValue(null),
}));

// ---------------------------------------------------------------------------
// Test data
// ---------------------------------------------------------------------------
const CONV_1 = {
  id: 1,
  user_id: 1,
  title: 'Test conversation',
  provider: 'openai',
  model: 'gpt-4',
  created_at: new Date(Date.now() - 60_000).toISOString(),
  updated_at: new Date(Date.now() - 60_000).toISOString(),
  message_count: 2,
};

const CONV_2 = {
  id: 2,
  user_id: 1,
  title: null,
  provider: 'anthropic',
  model: null,
  created_at: new Date(Date.now() - 3600_000).toISOString(),
  updated_at: new Date(Date.now() - 3600_000).toISOString(),
  message_count: 0,
};

const DETAIL_1 = {
  ...CONV_1,
  messages: [
    {
      id: 10,
      conversation_id: 1,
      role: 'user' as const,
      content: 'Hello assistant',
      tool_calls_json: null,
      created_at: new Date(Date.now() - 50_000).toISOString(),
    },
    {
      id: 11,
      conversation_id: 1,
      role: 'assistant' as const,
      content: 'Hello! How can I help?',
      tool_calls_json: null,
      created_at: new Date(Date.now() - 45_000).toISOString(),
    },
  ],
};

const AI_CONFIG_OPENAI = {
  id: 1,
  user_id: 1,
  provider: 'openai',
  has_key: true,
  model: 'gpt-4',
  base_url: null,
  scope: 'user',
  is_active: true,
  created_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
};

const AI_CONFIG_INACTIVE = {
  id: 2,
  user_id: 1,
  provider: 'anthropic',
  has_key: false,
  model: null,
  base_url: null,
  scope: 'user',
  is_active: false,
  created_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
};

// Stub clipboard API
const writeTextMock = vi.fn().mockResolvedValue(undefined);
Object.defineProperty(navigator, 'clipboard', {
  value: { writeText: writeTextMock },
  writable: true,
});


// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
function renderAIChat() {
  return render(
    <ToastProvider>
      <AIChat />
    </ToastProvider>,
  );
}

function setupDefaultMocks() {
  mockAiChatList.mockResolvedValue([CONV_1, CONV_2]);
  mockAiChatGet.mockResolvedValue(DETAIL_1);
  mockAiConfigList.mockResolvedValue([AI_CONFIG_OPENAI, AI_CONFIG_INACTIVE]);
}

afterEach(() => {
  vi.clearAllMocks();
});

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('<AIChat /> - empty state', () => {
  it('renders the page heading', async () => {
    mockAiChatList.mockResolvedValue([]);
    mockAiConfigList.mockResolvedValue([]);
    renderAIChat();
    expect(screen.getByRole('heading', { name: /ai chat/i, level: 1 })).toBeInTheDocument();
    await waitFor(() => expect(mockAiChatList).toHaveBeenCalledOnce());
  });

  it('shows empty-state prompts when no conversation is selected and no conversations exist', async () => {
    mockAiChatList.mockResolvedValue([]);
    mockAiConfigList.mockResolvedValue([]);
    renderAIChat();
    await waitFor(() => expect(mockAiChatList).toHaveBeenCalled());
    expect(screen.getByText(/select a conversation/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /how many switches are unreachable/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /show today's alerts/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /which vlan has the most devices/i })).toBeInTheDocument();
  });
});

describe('<AIChat /> - conversation list', () => {
  it('lists conversations on mount', async () => {
    setupDefaultMocks();
    renderAIChat();
    await waitFor(() => expect(screen.getByText('Test conversation')).toBeInTheDocument());
    // CONV_2 has no title - should show "Untitled"
    expect(screen.getByText('Untitled')).toBeInTheDocument();
  });

  it('shows provider chips in the conversation list', async () => {
    setupDefaultMocks();
    renderAIChat();
    await waitFor(() => expect(screen.getAllByText('openai').length).toBeGreaterThan(0));
  });
});

describe('<AIChat /> - selecting a conversation', () => {
  it('loads and shows messages when a conversation is clicked', async () => {
    setupDefaultMocks();
    renderAIChat();
    await waitFor(() => screen.getByText('Test conversation'));

    const convRow = screen.getByRole('button', { name: /select conversation: test conversation/i });
    await userEvent.click(convRow);

    await waitFor(() => expect(mockAiChatGet).toHaveBeenCalledWith(1));
    await waitFor(() => expect(screen.getByText('Hello assistant')).toBeInTheDocument());
    expect(screen.getByText('Hello! How can I help?')).toBeInTheDocument();
  });

  it('shows the conversation title and provider in the panel toolbar', async () => {
    setupDefaultMocks();
    renderAIChat();
    await waitFor(() => screen.getByText('Test conversation'));

    const convRow = screen.getByRole('button', { name: /select conversation: test conversation/i });
    await userEvent.click(convRow);
    await waitFor(() => expect(screen.getByText('Hello assistant')).toBeInTheDocument());

    // Toolbar should show title + provider chip
    expect(screen.getAllByText('Test conversation').length).toBeGreaterThan(0);
  });
});

describe('<AIChat /> - posting a message', () => {
  beforeEach(() => {
    setupDefaultMocks();
    mockAiChatPostMessage.mockResolvedValue({
      id: 12,
      conversation_id: 1,
      role: 'assistant' as const,
      content: 'Got it!',
      tool_calls_json: null,
      created_at: new Date().toISOString(),
    });
    // After posting, re-fetch returns updated conversation
    mockAiChatGet.mockResolvedValue({
      ...DETAIL_1,
      messages: [
        ...DETAIL_1.messages,
        {
          id: 13,
          conversation_id: 1,
          role: 'user' as const,
          content: 'What is my switch count?',
          tool_calls_json: null,
          created_at: new Date().toISOString(),
        },
        {
          id: 14,
          conversation_id: 1,
          role: 'assistant' as const,
          content: 'You have 5 switches.',
          tool_calls_json: null,
          created_at: new Date().toISOString(),
        },
      ],
    });
  });

  it('appends the user bubble and assistant reply after sending', async () => {
    renderAIChat();
    await waitFor(() => screen.getByText('Test conversation'));

    const convRow = screen.getByRole('button', { name: /select conversation: test conversation/i });
    await userEvent.click(convRow);
    await waitFor(() => screen.getByText('Hello assistant'));

    const input = screen.getByRole('textbox', { name: /message input/i });
    await userEvent.type(input, 'What is my switch count?');
    await userEvent.keyboard('{Enter}');

    await waitFor(() => expect(mockAiChatPostMessage).toHaveBeenCalledWith(1, 'What is my switch count?'));
    await waitFor(() => expect(screen.getByText('You have 5 switches.')).toBeInTheDocument());
  });

  it('send button is disabled while submitting', async () => {
    // Make postMessage hang so we can inspect the disabled state mid-flight
    let resolve!: () => void;
    const pending = new Promise<typeof DETAIL_1['messages'][0]>((res) => {
      resolve = () => res({
        id: 99,
        conversation_id: 1,
        role: 'assistant' as const,
        content: 'OK',
        tool_calls_json: null,
        created_at: new Date().toISOString(),
      });
    });
    mockAiChatPostMessage.mockReturnValue(pending);

    renderAIChat();
    await waitFor(() => screen.getByText('Test conversation'));
    await userEvent.click(screen.getByRole('button', { name: /select conversation: test conversation/i }));
    await waitFor(() => screen.getByText('Hello assistant'));

    const input = screen.getByRole('textbox', { name: /message input/i });
    await userEvent.type(input, 'Are switches OK?');

    const sendBtn = screen.getByRole('button', { name: /send message/i });
    await userEvent.click(sendBtn);

    // While pending, send button should be disabled
    expect(sendBtn).toBeDisabled();

    // Resolve and let the component settle
    await act(async () => { resolve(); });
  });
});

describe('<AIChat /> - provider picker', () => {
  it('opens the provider picker when New Conversation is clicked', async () => {
    mockAiChatList.mockResolvedValue([]);
    mockAiConfigList.mockResolvedValue([AI_CONFIG_OPENAI, AI_CONFIG_INACTIVE]);
    renderAIChat();
    await waitFor(() => expect(mockAiChatList).toHaveBeenCalled());

    // "New conversation" button is in the rail
    const newBtn = screen.getByRole('button', { name: /new conversation/i });
    await userEvent.click(newBtn);

    expect(screen.getByRole('dialog', { name: /choose ai provider/i })).toBeInTheDocument();
  });

  it('shows only connected (active + has_key) providers in the picker', async () => {
    mockAiChatList.mockResolvedValue([]);
    mockAiConfigList.mockResolvedValue([AI_CONFIG_OPENAI, AI_CONFIG_INACTIVE]);
    renderAIChat();
    await waitFor(() => expect(mockAiChatList).toHaveBeenCalled());

    await userEvent.click(screen.getByRole('button', { name: /new conversation/i }));

    // Only openai should appear as a button; inactive anthropic should not
    expect(screen.getByRole('button', { name: /use provider openai/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /use provider anthropic/i })).not.toBeInTheDocument();
  });

  it('shows a CTA when no providers are connected', async () => {
    mockAiChatList.mockResolvedValue([]);
    mockAiConfigList.mockResolvedValue([]);
    renderAIChat();
    await waitFor(() => expect(mockAiChatList).toHaveBeenCalled());

    await userEvent.click(screen.getByRole('button', { name: /new conversation/i }));

    expect(screen.getByText(/no ai providers are connected/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /go to settings/i })).toBeInTheDocument();
  });
});

describe('<AIChat /> - delete confirmation', () => {
  it('shows the confirmation dialog when delete icon is clicked on a conversation', async () => {
    setupDefaultMocks();
    renderAIChat();
    await waitFor(() => screen.getByText('Test conversation'));

    const deleteBtn = screen.getByRole('button', { name: /delete conversation 1/i });
    await userEvent.click(deleteBtn);

    expect(screen.getByRole('dialog', { name: /delete conversation\?/i })).toBeInTheDocument();
    expect(screen.getByText(/permanently delete/i)).toBeInTheDocument();
  });

  it('deletes the conversation and removes it from the list on confirm', async () => {
    setupDefaultMocks();
    mockAiChatDelete.mockResolvedValue(undefined);
    renderAIChat();
    await waitFor(() => screen.getByText('Test conversation'));

    await userEvent.click(screen.getByRole('button', { name: /delete conversation 1/i }));
    const confirmBtn = screen.getByRole('button', { name: /^delete$/i });
    await userEvent.click(confirmBtn);

    await waitFor(() => expect(mockAiChatDelete).toHaveBeenCalledWith(1));
    await waitFor(() => expect(screen.queryByText('Test conversation')).not.toBeInTheDocument());
  });

  it('cancels the deletion when Cancel is clicked', async () => {
    setupDefaultMocks();
    renderAIChat();
    await waitFor(() => screen.getByText('Test conversation'));

    await userEvent.click(screen.getByRole('button', { name: /delete conversation 1/i }));
    await userEvent.click(screen.getByRole('button', { name: /cancel/i }));

    expect(mockAiChatDelete).not.toHaveBeenCalled();
    expect(screen.getByText('Test conversation')).toBeInTheDocument();
  });
});

describe('<AIChat /> - copy as markdown', () => {
  it('copies the conversation as markdown when toolbar copy button is clicked', async () => {
    setupDefaultMocks();
    renderAIChat();
    await waitFor(() => screen.getByText('Test conversation'));

    await userEvent.click(screen.getByRole('button', { name: /select conversation: test conversation/i }));
    await waitFor(() => screen.getByText('Hello assistant'));

    await userEvent.click(screen.getByRole('button', { name: /copy conversation as markdown/i }));

    expect(writeTextMock).toHaveBeenCalled();
    const copied: string = writeTextMock.mock.calls[0][0];
    expect(copied).toContain('Test conversation');
    expect(copied).toContain('Hello assistant');
    expect(copied).toContain('Hello! How can I help?');
  });
});

describe('<AIChat /> - tool messages', () => {
  it('renders tool name chips on assistant messages that have preceding tool rows', async () => {
    mockAiConfigList.mockResolvedValue([AI_CONFIG_OPENAI]);
    mockAiChatList.mockResolvedValue([CONV_1]);
    mockAiChatGet.mockResolvedValue({
      ...CONV_1,
      messages: [
        {
          id: 1,
          conversation_id: 1,
          role: 'user' as const,
          content: 'List switches',
          tool_calls_json: null,
          created_at: new Date(Date.now() - 5000).toISOString(),
        },
        {
          id: 2,
          conversation_id: 1,
          role: 'tool' as const,
          content: 'list_switches',
          tool_calls_json: null,
          created_at: new Date(Date.now() - 4000).toISOString(),
        },
        {
          id: 3,
          conversation_id: 1,
          role: 'assistant' as const,
          content: 'You have 3 switches: SW-01, SW-02, SW-03.',
          tool_calls_json: null,
          created_at: new Date(Date.now() - 3000).toISOString(),
        },
      ],
    });

    renderAIChat();
    await waitFor(() => screen.getByText('Test conversation'));
    await userEvent.click(screen.getByRole('button', { name: /select conversation: test conversation/i }));
    await waitFor(() => screen.getByText('You have 3 switches: SW-01, SW-02, SW-03.'));

    // Tool chip should appear
    expect(screen.getByText('Tool: list_switches')).toBeInTheDocument();
  });
});
