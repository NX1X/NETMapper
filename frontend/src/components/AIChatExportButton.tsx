// AIChatExportButton
//
// Downloads the active conversation as a self-contained HTML file via the
// backend endpoint GET /me/ai-conversations/{id}/export.html.
//
// Security: no dangerouslySetInnerHTML, no eval, no localStorage.
// The Blob URL is revoked immediately after the click is dispatched.

import React, { useCallback, useState } from 'react';
import {
  CircularProgress,
  Tooltip,
} from '@mui/material';
import { FileDownload as FileDownloadIcon } from '@mui/icons-material';
import { aiChatApi } from '../services/api';
import { useToast } from '../hooks/useToast';
import { IconButton } from '@mui/material';

export interface AIChatExportButtonProps {
  conversationId: number;
  title?: string | null;
}

// Sanitise a conversation title into a safe filename fragment.
// Strips everything that is not alphanumeric, a hyphen, or an underscore,
// then trims to 60 characters to keep the filename reasonable.
function sanitiseTitle(title: string | null | undefined): string {
  if (!title) return '';
  return title
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '-')
    .replace(/-{2,}/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 60);
}

export const AIChatExportButton: React.FC<AIChatExportButtonProps> = ({
  conversationId,
  title,
}) => {
  const [loading, setLoading] = useState(false);
  const pushToast = useToast();

  const handleDownload = useCallback(async () => {
    if (loading) return;
    setLoading(true);
    try {
      const blob = await aiChatApi.exportHtml(conversationId);
      const objectUrl = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = objectUrl;
      const titlePart = sanitiseTitle(title);
      anchor.download = titlePart
        ? `conversation-${titlePart}.html`
        : `conversation-${conversationId}.html`;
      anchor.style.display = 'none';
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      URL.revokeObjectURL(objectUrl);
      pushToast('Conversation downloaded', 'success');
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : 'HTML export failed',
        'error',
      );
    } finally {
      setLoading(false);
    }
  }, [conversationId, loading, pushToast, title]);

  return (
    <Tooltip title="Download conversation as HTML">
      <span>
        <IconButton
          size="small"
          onClick={() => void handleDownload()}
          disabled={loading}
          aria-label="Download HTML"
          aria-busy={loading}
        >
          {loading ? <CircularProgress size={16} /> : <FileDownloadIcon fontSize="small" />}
        </IconButton>
      </span>
    </Tooltip>
  );
};
