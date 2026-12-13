// AIConversationPinButton - toggles the pinned state of an AI conversation.
// Outlined PushPin when unpinned; filled PushPin when pinned.
// Calls aiChatApi.pin / aiChatApi.unpin and surfaces success/failure via toast.

import React, { useCallback, useState } from 'react';
import { CircularProgress, IconButton, Tooltip } from '@mui/material';
import {
  PushPin as PushPinFilledIcon,
  PushPinOutlined as PushPinOutlinedIcon,
} from '@mui/icons-material';
import { useContext } from 'react';
import { ToastContext } from '../contexts/toastContextValue';
import { aiChatApi } from '../services/api';
import type { AIConversationResponse } from '../types';

export interface AIConversationPinButtonProps {
  conversationId: number;
  /** Non-null ISO string when pinned; null/undefined when unpinned. */
  pinnedAt: string | null | undefined;
  /** Called with the updated conversation after a successful pin/unpin. */
  onChanged: (updated: AIConversationResponse) => void;
}

export const AIConversationPinButton: React.FC<AIConversationPinButtonProps> = ({
  conversationId,
  pinnedAt,
  onChanged,
}) => {
  const [busy, setBusy] = useState(false);
  const toastCtx = useContext(ToastContext);

  const isPinned = Boolean(pinnedAt);

  const handleToggle = useCallback(
    async (e: React.MouseEvent | React.KeyboardEvent) => {
      e.stopPropagation();
      if (busy) return;
      setBusy(true);
      try {
        const updated = isPinned
          ? await aiChatApi.unpin(conversationId)
          : await aiChatApi.pin(conversationId);
        onChanged(updated);
        toastCtx?.pushToast(
          isPinned ? 'Conversation unpinned' : 'Conversation pinned',
          'success',
        );
      } catch (err) {
        toastCtx?.pushToast(
          err instanceof Error ? err.message : 'Failed to update pin',
          'error',
        );
      } finally {
        setBusy(false);
      }
    },
    [busy, isPinned, conversationId, onChanged, toastCtx],
  );

  const label = isPinned ? 'Unpin conversation' : 'Pin conversation';

  return (
    <Tooltip title={label}>
      <span>
        <IconButton
          size="small"
          onClick={(e) => void handleToggle(e)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') void handleToggle(e);
          }}
          aria-label={label}
          disabled={busy}
          sx={{
            opacity: isPinned ? 1 : 0.5,
            '&:hover': { opacity: 1 },
            color: isPinned ? 'primary.main' : undefined,
          }}
        >
          {busy ? (
            <CircularProgress size={16} />
          ) : isPinned ? (
            <PushPinFilledIcon fontSize="small" />
          ) : (
            <PushPinOutlinedIcon fontSize="small" />
          )}
        </IconButton>
      </span>
    </Tooltip>
  );
};
