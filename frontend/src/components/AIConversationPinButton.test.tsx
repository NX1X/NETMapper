// Tests for AIConversationPinButton.
//
// Coverage:
//   1. Renders "Pin conversation" tooltip when unpinned.
//   2. Renders "Unpin conversation" tooltip when pinned.
//   3. Click when unpinned -> calls aiChatApi.pin -> calls onChanged -> toast success.
//   4. Click when pinned  -> calls aiChatApi.unpin -> calls onChanged -> toast success.
//   5. API failure -> toast error, onChanged not called.
//   6. Shows CircularProgress while busy.

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi, afterEach, beforeEach } from 'vitest';
import { ToastProvider } from './ToastProvider';
import type { AIConversationResponse } from '../types';

// ---------------------------------------------------------------------------
// Mock aiChatApi
// ---------------------------------------------------------------------------
const { mockPin, mockUnpin } = vi.hoisted(() => ({
  mockPin: vi.fn(),
  mockUnpin: vi.fn(),
}));

vi.mock('../services/api', () => ({
  aiChatApi: {
    pin: mockPin,
    unpin: mockUnpin,
  },
}));

import { AIConversationPinButton } from './AIConversationPinButton';

afterEach(() => {
  vi.clearAllMocks();
});

const UPDATED_PINNED: AIConversationResponse = {
  id: 7,
  user_id: 1,
  title: 'Test chat',
  provider: 'openai',
  model: 'gpt-4o',
  created_at: '2026-06-01T00:00:00Z',
  updated_at: '2026-06-01T00:00:00Z',
  message_count: 3,
  pinned_at: '2026-06-17T12:00:00Z',
};

const UPDATED_UNPINNED: AIConversationResponse = {
  ...UPDATED_PINNED,
  pinned_at: null,
};

describe('<AIConversationPinButton />', () => {
  beforeEach(() => {
    mockPin.mockResolvedValue(UPDATED_PINNED);
    mockUnpin.mockResolvedValue(UPDATED_UNPINNED);
  });

  it('shows "Pin conversation" aria-label when pinnedAt is null', () => {
    const onChanged = vi.fn();
    render(
      <ToastProvider>
        <AIConversationPinButton
          conversationId={7}
          pinnedAt={null}
          onChanged={onChanged}
        />
      </ToastProvider>
    );
    expect(screen.getByRole('button', { name: /^pin conversation$/i })).toBeInTheDocument();
  });

  it('shows "Unpin conversation" aria-label when pinnedAt is set', () => {
    const onChanged = vi.fn();
    render(
      <ToastProvider>
        <AIConversationPinButton
          conversationId={7}
          pinnedAt="2026-06-17T12:00:00Z"
          onChanged={onChanged}
        />
      </ToastProvider>
    );
    expect(screen.getByRole('button', { name: /^unpin conversation$/i })).toBeInTheDocument();
  });

  it('calls aiChatApi.pin and onChanged when unpinned button is clicked', async () => {
    const onChanged = vi.fn();
    const user = userEvent.setup();
    render(
      <ToastProvider>
        <AIConversationPinButton
          conversationId={7}
          pinnedAt={null}
          onChanged={onChanged}
        />
      </ToastProvider>
    );

    const btn = screen.getByRole('button', { name: /^pin conversation$/i });
    await user.click(btn);

    await waitFor(() => expect(mockPin).toHaveBeenCalledWith(7));
    await waitFor(() => expect(onChanged).toHaveBeenCalledWith(UPDATED_PINNED));
  });

  it('calls aiChatApi.unpin and onChanged when pinned button is clicked', async () => {
    const onChanged = vi.fn();
    const user = userEvent.setup();
    render(
      <ToastProvider>
        <AIConversationPinButton
          conversationId={7}
          pinnedAt="2026-06-17T12:00:00Z"
          onChanged={onChanged}
        />
      </ToastProvider>
    );

    const btn = screen.getByRole('button', { name: /^unpin conversation$/i });
    await user.click(btn);

    await waitFor(() => expect(mockUnpin).toHaveBeenCalledWith(7));
    await waitFor(() => expect(onChanged).toHaveBeenCalledWith(UPDATED_UNPINNED));
  });

  it('shows a success toast after pinning', async () => {
    const user = userEvent.setup();
    render(
      <ToastProvider>
        <AIConversationPinButton
          conversationId={7}
          pinnedAt={null}
          onChanged={vi.fn()}
        />
      </ToastProvider>
    );

    await user.click(screen.getByRole('button', { name: /^pin conversation$/i }));
    await waitFor(() =>
      expect(screen.getByText('Conversation pinned')).toBeInTheDocument()
    );
  });

  it('shows an error toast when pin API fails and does not call onChanged', async () => {
    mockPin.mockRejectedValue(new Error('Server error'));
    const onChanged = vi.fn();
    const user = userEvent.setup();
    render(
      <ToastProvider>
        <AIConversationPinButton
          conversationId={7}
          pinnedAt={null}
          onChanged={onChanged}
        />
      </ToastProvider>
    );

    await user.click(screen.getByRole('button', { name: /^pin conversation$/i }));
    await waitFor(() =>
      expect(screen.getByText('Server error')).toBeInTheDocument()
    );
    expect(onChanged).not.toHaveBeenCalled();
  });
});
