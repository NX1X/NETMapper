// AI Chat Page
// Route: #/ai-chat
//
// Two-column layout: conversation list rail (desktop) + active conversation panel.
// Markdown is rendered with a small inline renderer (no new deps).
// No localStorage use; no eval/innerHTML from user data.

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  IconButton,
  Menu,
  MenuItem,
  Paper,
  Skeleton,
  TextField,
  Tooltip,
  Typography,
  useMediaQuery,
  useTheme,
} from '@mui/material';
import {
  Add as AddIcon,
  ContentCopy as CopyIcon,
  Delete as DeleteIcon,
  FileDownload as ExportIcon,
  Send as SendIcon,
  HelpOutlined as HelpIcon,
} from '@mui/icons-material';
import { useContext } from 'react';
import { ToastContext } from '../contexts/toastContextValue';
import { ContextHelpDrawer } from '../components/ContextHelpDrawer';
import { PageTour } from '../components/PageTour';
import { AIChatSearchInput } from '../components/AIChatSearchInput';
import { AIConversationPinButton } from '../components/AIConversationPinButton';
import { AIChatExportButton } from '../components/AIChatExportButton';
import { AiPromptInsertMenu } from '../components/AiPromptInsertMenu';
import { getTourForPage, isTourSeen } from '../hooks/usePageTours';
import { aiChatApi, aiConfigApi } from '../services/api';
import { takePendingAiQuery } from '../services/aiHandoff';
import type {
  AIConversationResponse,
  AIConversationDetailResponse,
  AIMessageResponse,
  AIProvider,
  AISearchHit,
  UserAIConfig,
} from '../types';
import { formatDistanceToNow } from 'date-fns';
import { RecommendationCodeBlock } from '../components/RecommendationCodeBlock';
import { PageSettingsLink } from '../components/PageSettingsLink';

// ---------------------------------------------------------------------------
// Tiny safe markdown renderer - handles bold, inline-code, fenced code blocks,
// headings (# ## ###), and plain paragraphs. No innerHTML; all text nodes are
// set via React's text rendering. This avoids adding react-markdown as a dep.
// ---------------------------------------------------------------------------

interface MdSegment {
  type: 'text' | 'bold' | 'code';
  value: string;
}

function parseLine(line: string): MdSegment[] {
  // Split on **bold** and `inline code` markers.
  const segments: MdSegment[] = [];
  // Pattern: **...** or `...`
  const re = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line)) !== null) {
    if (m.index > last) {
      segments.push({ type: 'text', value: line.slice(last, m.index) });
    }
    const raw = m[0];
    if (raw.startsWith('**')) {
      segments.push({ type: 'bold', value: raw.slice(2, -2) });
    } else {
      segments.push({ type: 'code', value: raw.slice(1, -1) });
    }
    last = m.index + raw.length;
  }
  if (last < line.length) {
    segments.push({ type: 'text', value: line.slice(last) });
  }
  return segments;
}

function renderLineSegments(segments: MdSegment[], key: string): React.ReactNode {
  return (
    <React.Fragment key={key}>
      {segments.map((seg, i) => {
        if (seg.type === 'bold') {
          return <strong key={i}>{seg.value}</strong>;
        }
        if (seg.type === 'code') {
          return (
            <Box
              component="code"
              key={i}
              sx={{
                fontFamily: 'monospace',
                bgcolor: 'action.hover',
                borderRadius: 0.5,
                px: 0.5,
                fontSize: '0.85em',
              }}
            >
              {seg.value}
            </Box>
          );
        }
        return <React.Fragment key={i}>{seg.value}</React.Fragment>;
      })}
    </React.Fragment>
  );
}

interface MdBlock {
  type: 'paragraph' | 'code' | 'heading';
  level?: number;   // for heading
  value: string;    // raw text or code content
  lines?: string[]; // paragraph lines
  language?: string; // fence language, e.g. 'bash' or 'recommendation'
}

function parseMarkdown(text: string): MdBlock[] {
  const lines = text.split('\n');
  const blocks: MdBlock[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    // Fenced code block
    if (line.startsWith('```')) {
      // Capture the optional language tag on the opener (e.g. ```recommendation).
      const language = line.slice(3).trim() || undefined;
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i].startsWith('```')) {
        codeLines.push(lines[i]);
        i++;
      }
      i++; // skip closing ```
      blocks.push({ type: 'code', value: codeLines.join('\n'), language });
      continue;
    }
    // Heading
    const headingMatch = /^(#{1,3})\s+(.+)/.exec(line);
    if (headingMatch) {
      blocks.push({
        type: 'heading',
        level: headingMatch[1].length,
        value: headingMatch[2],
      });
      i++;
      continue;
    }
    // Blank line - just skip
    if (line.trim() === '') {
      i++;
      continue;
    }
    // Paragraph - collect consecutive non-blank, non-heading, non-code lines
    const paraLines: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() !== '' &&
      !lines[i].startsWith('```') &&
      !/^#{1,3}\s/.test(lines[i])
    ) {
      paraLines.push(lines[i]);
      i++;
    }
    if (paraLines.length > 0) {
      blocks.push({ type: 'paragraph', value: paraLines.join('\n'), lines: paraLines });
    }
  }
  return blocks;
}

interface MarkdownViewProps {
  content: string;
}

// Markdown memoization.
//
// Two levels of caching:
//
// 1. React.memo wraps the component so when the parent AIChat re-renders
//    (which happens on every keystroke in the input field), each message's
//    MarkdownView is skipped when its content prop hasn't changed. Without
//    this, a 50-message conversation re-parses every message on every
//    keystroke - visibly janky at scale.
//
// 2. useMemo inside the body caches parseMarkdown(content) so even if the
//    component does re-render (e.g. wrapped in a parent that ignores
//    React.memo), the parser only fires when content changes. Defence in
//    depth + protects against future regressions where someone passes a
//    new ref for the same string.
const MarkdownViewInner: React.FC<MarkdownViewProps> = ({ content }) => {
  const blocks = React.useMemo(() => parseMarkdown(content), [content]);
  return (
    <Box>
      {blocks.map((block, bi) => {
        if (block.type === 'code') {
          // Render ```recommendation fences with the safe-mode UX
          // (warning border, copy button, "not auto-executed" caption).
          if (block.language === 'recommendation') {
            return <RecommendationCodeBlock key={bi} code={block.value} />;
          }
          return (
            <Box
              key={bi}
              component="pre"
              sx={{
                fontFamily: 'monospace',
                fontSize: '0.82rem',
                bgcolor: 'action.hover',
                borderRadius: 1,
                p: 1.5,
                overflowX: 'auto',
                my: 0.5,
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-word',
              }}
            >
              {block.value}
            </Box>
          );
        }
        if (block.type === 'heading') {
          const variant = block.level === 1 ? 'h6' : block.level === 2 ? 'subtitle1' : 'subtitle2';
          return (
            <Typography key={bi} variant={variant} sx={{ fontWeight: 700, mt: bi > 0 ? 1 : 0 }}>
              {renderLineSegments(parseLine(block.value), `h-${bi}`)}
            </Typography>
          );
        }
        // paragraph
        return (
          <Typography key={bi} variant="body2" sx={{ mb: 0.5 }}>
            {renderLineSegments(parseLine(block.value), `p-${bi}`)}
          </Typography>
        );
      })}
    </Box>
  );
};

const MarkdownView = React.memo(MarkdownViewInner);
MarkdownView.displayName = 'MarkdownView';

// ---------------------------------------------------------------------------
// Relative time helper
// ---------------------------------------------------------------------------
function relTime(iso: string): string {
  try {
    return formatDistanceToNow(new Date(iso), { addSuffix: true });
  } catch {
    return iso;
  }
}

// ---------------------------------------------------------------------------
// Conversation list rail
// ---------------------------------------------------------------------------
interface ConversationRailProps {
  conversations: AIConversationResponse[];
  activeId: number | null;
  onSelect: (id: number) => void;
  onNew: () => void;
  onDelete: (id: number) => void;
  onPinChanged: (updated: AIConversationResponse) => void;
  loading: boolean;
  // Conversation search
  searchValue: string;
  onSearchChange: (v: string) => void;
  onSearch: (q: string) => void;
  searchHits: AISearchHit[];
  searchLoading: boolean;
  onSearchSelect: (conversationId: number, messageId?: number) => void;
}

const ConversationRail: React.FC<ConversationRailProps> = ({
  conversations,
  activeId,
  onSelect,
  onNew,
  onDelete,
  onPinChanged,
  loading,
  searchValue,
  onSearchChange,
  onSearch,
  searchHits,
  searchLoading,
  onSearchSelect,
}) => {
  // Split into pinned and unpinned to render the divider.
  const pinned = conversations.filter((c) => c.pinned_at);
  const unpinned = conversations.filter((c) => !c.pinned_at);
  const hasPinned = pinned.length > 0;

  return (
    <Box
      sx={{
        width: 280,
        flexShrink: 0,
        display: 'flex',
        flexDirection: 'column',
        borderRight: 1,
        borderColor: 'divider',
        height: '100%',
      }}
    >
      <Box sx={{ p: 1.5, borderBottom: 1, borderColor: 'divider', display: 'flex', flexDirection: 'column', gap: 1 }}>
        <Button
          fullWidth
          variant="contained"
          size="small"
          startIcon={<AddIcon />}
          onClick={onNew}
          aria-label="New conversation"
        >
          New conversation
        </Button>
        {/* Conversation search input */}
        <AIChatSearchInput
          value={searchValue}
          onChange={onSearchChange}
          onSearch={onSearch}
          hits={searchHits}
          loading={searchLoading}
          onSelect={onSearchSelect}
        />
      </Box>
      <Box sx={{ flexGrow: 1, overflowY: 'auto' }}>
        {loading && conversations.length === 0 && (
          <Box sx={{ p: 2 }}>
            <Skeleton variant="text" />
            <Skeleton variant="text" width="60%" />
          </Box>
        )}
        {!loading && conversations.length === 0 && (
          <Typography
            variant="body2"
            sx={{
              color: "text.secondary",
              p: 2
            }}>
            No conversations yet.
          </Typography>
        )}
        {/* Pinned section */}
        {hasPinned && (
          <>
            <Box sx={{ px: 1.5, py: 0.5, bgcolor: 'action.hover' }}>
              <Typography
                variant="caption"
                sx={{
                  color: "text.secondary",
                  fontWeight: 600
                }}>
                Pinned
              </Typography>
            </Box>
            {pinned.map((conv) => (
              <ConversationRow
                key={conv.id}
                conv={conv}
                activeId={activeId}
                onSelect={onSelect}
                onDelete={onDelete}
                onPinChanged={onPinChanged}
              />
            ))}
            {unpinned.length > 0 && (
              <Box sx={{ px: 1.5, py: 0.5, bgcolor: 'action.hover' }}>
                <Typography
                  variant="caption"
                  sx={{
                    color: "text.secondary",
                    fontWeight: 600
                  }}>
                  Recent
                </Typography>
              </Box>
            )}
          </>
        )}
        {/* Unpinned (or all when nothing is pinned) */}
        {unpinned.map((conv) => (
          <ConversationRow
            key={conv.id}
            conv={conv}
            activeId={activeId}
            onSelect={onSelect}
            onDelete={onDelete}
            onPinChanged={onPinChanged}
          />
        ))}
      </Box>
    </Box>
  );
};

// ---------------------------------------------------------------------------
// Single conversation row (extracted to keep ConversationRail readable)
// ---------------------------------------------------------------------------
interface ConversationRowProps {
  conv: AIConversationResponse;
  activeId: number | null;
  onSelect: (id: number) => void;
  onDelete: (id: number) => void;
  onPinChanged: (updated: AIConversationResponse) => void;
}

const ConversationRow: React.FC<ConversationRowProps> = ({
  conv,
  activeId,
  onSelect,
  onDelete,
  onPinChanged,
}) => (
  <Box
    sx={{
      display: 'flex',
      alignItems: 'flex-start',
      gap: 0.5,
      px: 1.5,
      py: 1,
      cursor: 'pointer',
      bgcolor: conv.id === activeId ? 'action.selected' : undefined,
      '&:hover': { bgcolor: 'action.hover' },
      borderBottom: 1,
      borderColor: 'divider',
    }}
    onClick={() => onSelect(conv.id)}
    role="button"
    tabIndex={0}
    onKeyDown={(e) => {
      if (e.key === 'Enter' || e.key === ' ') onSelect(conv.id);
    }}
    aria-label={`Select conversation: ${conv.title ?? 'Untitled'}`}
  >
    <Box sx={{ flexGrow: 1, minWidth: 0 }}>
      <Typography
        variant="body2"
        noWrap
        sx={{ fontWeight: conv.id === activeId ? 700 : 400 }}
        title={conv.title ?? 'Untitled'}
      >
        {conv.title ? conv.title.slice(0, 60) : 'Untitled'}
      </Typography>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, mt: 0.25 }}>
        <Chip label={conv.provider} size="small" variant="outlined" sx={{ height: 18, fontSize: 10 }} />
        <Typography variant="caption" noWrap sx={{
          color: "text.secondary"
        }}>
          {relTime(conv.updated_at)}
        </Typography>
      </Box>
    </Box>
    {/* Pin toggle */}
    <AIConversationPinButton
      conversationId={conv.id}
      pinnedAt={conv.pinned_at}
      onChanged={onPinChanged}
    />
    <Tooltip title="Delete conversation">
      <IconButton
        size="small"
        onClick={(e) => {
          e.stopPropagation();
          onDelete(conv.id);
        }}
        aria-label={`Delete conversation ${conv.id}`}
        sx={{ opacity: 0.5, '&:hover': { opacity: 1 } }}
      >
        <DeleteIcon fontSize="small" />
      </IconButton>
    </Tooltip>
  </Box>
);

// ---------------------------------------------------------------------------
// Message bubble
// ---------------------------------------------------------------------------
interface MessageBubbleProps {
  message: AIMessageResponse;
  /** Tool messages that immediately precede this message */
  toolMessages?: AIMessageResponse[];
}

const MessageBubble: React.FC<MessageBubbleProps> = ({ message, toolMessages }) => {
  const isUser = message.role === 'user';

  // Parse tool_calls_json for assistant messages to show which tools fired.
  let toolNames: string[] = [];
  if (message.role === 'assistant' && message.tool_calls_json) {
    try {
      const parsed = JSON.parse(message.tool_calls_json) as Array<{ name?: string }>;
      toolNames = parsed.map((t) => t.name ?? 'tool').filter(Boolean);
    } catch {
      // ignore malformed JSON
    }
  }

  // Collect tool names from sibling tool-role messages if present.
  if (toolMessages && toolMessages.length > 0) {
    for (const tm of toolMessages) {
      if (tm.role === 'tool' && !toolNames.includes(tm.content)) {
        toolNames.push(tm.content);
      }
    }
  }

  return (
    <Box
      sx={{
        display: 'flex',
        justifyContent: isUser ? 'flex-end' : 'flex-start',
        mb: 1.5,
      }}
    >
      <Box sx={{ maxWidth: '80%' }}>
        {toolNames.length > 0 && (
          <Box sx={{ mb: 0.5, display: 'flex', gap: 0.5, flexWrap: 'wrap' }}>
            {toolNames.map((name, i) => (
              <Chip
                key={i}
                label={`Tool: ${name}`}
                size="small"
                variant="outlined"
                color="info"
                sx={{ fontSize: 10, height: 18 }}
              />
            ))}
          </Box>
        )}
        <Paper
          elevation={0}
          sx={{
            px: 1.5,
            py: 1,
            bgcolor: isUser ? 'primary.light' : 'action.hover',
            borderRadius: 2,
            borderTopRightRadius: isUser ? 0 : 2,
            borderTopLeftRadius: isUser ? 2 : 0,
          }}
        >
          {isUser ? (
            <Typography variant="body2" sx={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
              {message.content}
            </Typography>
          ) : (
            <MarkdownView content={message.content} />
          )}
        </Paper>
        <Typography
          variant="caption"
          sx={{
            color: "text.disabled",
            display: 'block',
            mt: 0.25,
            textAlign: isUser ? 'right' : 'left'
          }}>
          {relTime(message.created_at)}
        </Typography>
      </Box>
    </Box>
  );
};

// ---------------------------------------------------------------------------
// Provider picker dialog
// ---------------------------------------------------------------------------
interface ProviderPickerProps {
  open: boolean;
  configs: UserAIConfig[];
  onSelect: (provider: AIProvider, model?: string) => void;
  onClose: () => void;
  onNavigateSettings: () => void;
}

const ProviderPickerDialog: React.FC<ProviderPickerProps> = ({
  open,
  configs,
  onSelect,
  onClose,
  onNavigateSettings,
}) => {
  const connected = configs.filter((c) => c.is_active && c.has_key);
  return (
    <Dialog open={open} onClose={onClose} maxWidth="xs" fullWidth aria-labelledby="provider-picker-title">
      <DialogTitle id="provider-picker-title">Choose AI provider</DialogTitle>
      <DialogContent>
        {connected.length === 0 ? (
          <Box>
            <Typography variant="body2" sx={{ mb: 2 }}>
              No AI providers are connected. Add one in Settings - AI first.
            </Typography>
            <Button variant="outlined" size="small" onClick={onNavigateSettings}>
              Go to Settings - AI
            </Button>
          </Box>
        ) : (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1, pt: 0.5 }}>
            {connected.map((c) => (
              <Button
                key={c.id}
                variant="outlined"
                onClick={() => onSelect(c.provider as AIProvider, c.model ?? undefined)}
                aria-label={`Use provider ${c.provider}`}
              >
                {c.provider}
                {c.model ? ` / ${c.model}` : ''}
              </Button>
            ))}
          </Box>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
      </DialogActions>
    </Dialog>
  );
};

// ---------------------------------------------------------------------------
// Delete confirmation dialog
// ---------------------------------------------------------------------------
interface DeleteConfirmProps {
  open: boolean;
  onConfirm: () => void;
  onClose: () => void;
}

const DeleteConfirmDialog: React.FC<DeleteConfirmProps> = ({ open, onConfirm, onClose }) => (
  <Dialog open={open} onClose={onClose} maxWidth="xs" fullWidth aria-labelledby="delete-confirm-title">
    <DialogTitle id="delete-confirm-title">Delete conversation?</DialogTitle>
    <DialogContent>
      <Typography variant="body2">
        This will permanently delete the conversation and all its messages.
      </Typography>
    </DialogContent>
    <DialogActions>
      <Button onClick={onClose}>Cancel</Button>
      <Button variant="contained" color="error" onClick={onConfirm}>
        Delete
      </Button>
    </DialogActions>
  </Dialog>
);

// ---------------------------------------------------------------------------
// Example prompts shown when no conversation is selected
// ---------------------------------------------------------------------------
const EXAMPLE_PROMPTS = [
  'How many switches are unreachable?',
  'Show today\'s alerts',
  'Which VLAN has the most devices?',
];

// ---------------------------------------------------------------------------
// Main AIChat page
// ---------------------------------------------------------------------------
export const AIChat: React.FC = () => {
  const theme = useTheme();
  const isDesktop = useMediaQuery(theme.breakpoints.up('md'));

  // Conversation list
  const [conversations, setConversations] = useState<AIConversationResponse[]>([]);
  const [convLoading, setConvLoading] = useState(true);
  const [convError, setConvError] = useState<string | null>(null);

  // Active conversation
  const [activeConv, setActiveConv] = useState<AIConversationDetailResponse | null>(null);
  const [activeLoading, setActiveLoading] = useState(false);

  // Sending state
  const [inputValue, setInputValue] = useState('');
  const [sending, setSending] = useState(false);
  // Optimistic user message shown while awaiting reply
  const [pendingUserMsg, setPendingUserMsg] = useState<string | null>(null);

  // Provider picker
  const [pickerOpen, setPickerOpen] = useState(false);
  const [aiConfigs, setAiConfigs] = useState<UserAIConfig[]>([]);

  // Delete confirmation
  const [deleteTarget, setDeleteTarget] = useState<number | null>(null);

  // Error snackbar
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Clipboard feedback
  const [copyDone, setCopyDone] = useState(false);

  // Conversation search state
  const [searchValue, setSearchValue] = useState('');
  const [searchHits, setSearchHits] = useState<AISearchHit[]>([]);
  const [searchLoading, setSearchLoading] = useState(false);

  // Export menu anchor
  const [exportAnchorEl, setExportAnchorEl] = useState<null | HTMLElement>(null);
  const exportMenuOpen = Boolean(exportAnchorEl);
  const toastCtx = useContext(ToastContext);
  // Stable no-op fallback when rendered outside ToastProvider (e.g. in tests).
  const pushToast = useCallback(
    (msg: string, severity?: 'success' | 'info' | 'warning' | 'error') => {
      toastCtx?.pushToast(msg, severity);
    },
    [toastCtx],
  );

  // Pre-populated prompt (from example buttons or mobile "new+prompt" flow)
  const [queuedPrompt, setQueuedPrompt] = useState<string | null>(null);

  // Scroll anchor at the bottom of the message list
  const bottomRef = useRef<HTMLDivElement | null>(null);

  const [helpOpen, setHelpOpen] = useState(false);
  const [tourActive, setTourActive] = useState(false);
  const aiChatTourSteps = getTourForPage('ai-chat') ?? [];

  // Auto-fire the tour on first visit.
  useEffect(() => {
    if (aiChatTourSteps.length > 0 && !isTourSeen('ai-chat')) {
      setTourActive(true);
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // ---------------------------------------------------------------------------
  // Load conversation list on mount
  // ---------------------------------------------------------------------------
  const loadConversations = useCallback(async () => {
    setConvLoading(true);
    setConvError(null);
    try {
      const list = await aiChatApi.list({ limit: 50 });
      setConversations(list);
    } catch (err) {
      setConvError(err instanceof Error ? err.message : 'Failed to load conversations');
    } finally {
      setConvLoading(false);
    }
  }, []);

  useEffect(() => {
    loadConversations();
  }, [loadConversations]);

  // Search handler - called by the debounced AIChatSearchInput.
  const handleSearch = useCallback(async (q: string) => {
    const trimmed = q.trim();
    if (!trimmed) {
      setSearchHits([]);
      return;
    }
    setSearchLoading(true);
    try {
      const hits = await aiChatApi.search(trimmed, 20);
      setSearchHits(hits);
    } catch {
      setSearchHits([]);
    } finally {
      setSearchLoading(false);
    }
  }, []);

  // Update conversation in local list after pin/unpin.
  const handlePinChanged = useCallback((updated: AIConversationResponse) => {
    setConversations((prev) => {
      const replaced = prev.map((c) => (c.id === updated.id ? { ...c, pinned_at: updated.pinned_at } : c));
      // Re-sort: pinned first (by pinned_at desc), then unpinned by updated_at desc.
      return [...replaced].sort((a, b) => {
        if (a.pinned_at && !b.pinned_at) return -1;
        if (!a.pinned_at && b.pinned_at) return 1;
        if (a.pinned_at && b.pinned_at) {
          return new Date(b.pinned_at).getTime() - new Date(a.pinned_at).getTime();
        }
        return new Date(b.updated_at).getTime() - new Date(a.updated_at).getTime();
      });
    });
  }, []);

  // Load AI configs for the provider picker
  useEffect(() => {
    aiConfigApi.list().then(setAiConfigs).catch(() => setAiConfigs([]));
  }, []);

  // Cmd+K AI passthrough handoff.
  // After the conversation list loads, consume any pending query stashed by
  // CommandPalette and set the input value so the user can review before sending.
  useEffect(() => {
    if (convLoading) return;
    const q = takePendingAiQuery();
    if (q) {
      setInputValue(q);
    }
  }, [convLoading]);

  // Auto-scroll to the bottom when messages change.
  // Guard for jsdom (test env) where scrollIntoView may be undefined.
  useEffect(() => {
    if (bottomRef.current && typeof bottomRef.current.scrollIntoView === 'function') {
      bottomRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [activeConv?.messages, pendingUserMsg]);

  // If there was a queued prompt after creating a conversation, fire it now
  useEffect(() => {
    if (queuedPrompt && activeConv && !sending) {
      const prompt = queuedPrompt;
      setQueuedPrompt(null);
      void handleSend(prompt);
    }
    // handleSend is stable via useCallback defined below; ignore dep warning
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [queuedPrompt, activeConv]);

  // ---------------------------------------------------------------------------
  // Select a conversation by ID
  // ---------------------------------------------------------------------------
  const selectConversation = useCallback(async (id: number) => {
    setActiveLoading(true);
    setActiveConv(null);
    try {
      const detail = await aiChatApi.get(id);
      setActiveConv(detail);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load conversation');
    } finally {
      setActiveLoading(false);
    }
  }, []);

  // Selecting a search hit navigates to that conversation.
  // Declared after selectConversation to avoid TS2448 (used before declaration).
  const handleSearchSelect = useCallback(
    (conversationId: number) => {
      setSearchValue('');
      setSearchHits([]);
      void selectConversation(conversationId);
    },
    [selectConversation],
  );

  // ---------------------------------------------------------------------------
  // New conversation flow
  // ---------------------------------------------------------------------------
  const openProviderPicker = useCallback(() => {
    setPickerOpen(true);
  }, []);

  const handleProviderSelect = useCallback(
    async (provider: AIProvider, model?: string) => {
      setPickerOpen(false);
      try {
        const conv = await aiChatApi.create({ provider, model });
        setConversations((prev) => [conv, ...prev]);
        await selectConversation(conv.id);
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : 'Failed to create conversation');
      }
    },
    [selectConversation]
  );

  // ---------------------------------------------------------------------------
  // Send a message
  // ---------------------------------------------------------------------------
  const handleSend = useCallback(
    async (overrideContent?: string) => {
      const content = (overrideContent ?? inputValue).trim();
      if (!content || !activeConv || sending) return;
      setInputValue('');
      setSending(true);
      setPendingUserMsg(content);
      try {
        const reply = await aiChatApi.postMessage(activeConv.id, content);
        // Reload the full conversation to get the persisted user+assistant messages
        const detail = await aiChatApi.get(activeConv.id);
        setActiveConv(detail);
        // Refresh the conversation list (title might have been auto-derived)
        setConversations((prev) =>
          prev.map((c) =>
            c.id === activeConv.id
              ? { ...c, title: detail.title, updated_at: reply.created_at, message_count: detail.messages.length }
              : c
          )
        );
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : 'Failed to send message');
        // Restore the input so the user can retry
        setInputValue(content);
      } finally {
        setSending(false);
        setPendingUserMsg(null);
      }
    },
    [inputValue, activeConv, sending]
  );

  // ---------------------------------------------------------------------------
  // Delete a conversation
  // ---------------------------------------------------------------------------
  const confirmDelete = useCallback(async () => {
    if (deleteTarget === null) return;
    const id = deleteTarget;
    setDeleteTarget(null);
    try {
      await aiChatApi.delete(id);
      setConversations((prev) => prev.filter((c) => c.id !== id));
      if (activeConv?.id === id) setActiveConv(null);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to delete conversation');
    }
  }, [deleteTarget, activeConv]);

  // ---------------------------------------------------------------------------
  // Copy conversation as markdown
  // ---------------------------------------------------------------------------
  const handleCopyMarkdown = useCallback(() => {
    if (!activeConv) return;
    const lines: string[] = [
      `# ${activeConv.title ?? 'Untitled'} (${activeConv.provider})`,
      '',
    ];
    for (const msg of activeConv.messages) {
      if (msg.role === 'tool') continue;
      lines.push(`## ${msg.role === 'user' ? 'You' : 'Assistant'}`);
      lines.push('');
      lines.push(msg.content);
      lines.push('');
    }
    const text = lines.join('\n');
    // Use the Clipboard API - no XSS risk since we own the data
    navigator.clipboard.writeText(text).then(() => {
      setCopyDone(true);
      setTimeout(() => setCopyDone(false), 2000);
    }).catch(() => {
      setErrorMsg('Clipboard copy failed');
    });
  }, [activeConv]);

  // ---------------------------------------------------------------------------
  // Export conversation (Markdown or JSON) via blob download
  // ---------------------------------------------------------------------------
  const handleExportMarkdown = useCallback(() => {
    if (!activeConv) return;
    setExportAnchorEl(null);
    const today = new Date().toISOString().slice(0, 10);
    const lines: string[] = [
      `# ${activeConv.title ?? 'Untitled'}`,
      '',
      `_Exported ${new Date().toLocaleString()}_`,
      '',
      '---',
      '',
    ];
    for (const msg of activeConv.messages) {
      if (msg.role === 'tool') continue;
      lines.push(`## ${msg.role === 'user' ? 'User' : 'Assistant'}`);
      lines.push('');
      lines.push(msg.content);
      lines.push('');
    }
    const blob = new Blob([lines.join('\n')], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `netmapper-chat-${activeConv.id}-${today}.md`;
    a.click();
    URL.revokeObjectURL(url);
    pushToast('Export complete', 'success');
  }, [activeConv, pushToast]);

  const handleExportJson = useCallback(() => {
    if (!activeConv) return;
    setExportAnchorEl(null);
    const today = new Date().toISOString().slice(0, 10);
    const payload = {
      id: activeConv.id,
      title: activeConv.title,
      provider: activeConv.provider,
      model: activeConv.model,
      created_at: activeConv.created_at,
      updated_at: activeConv.updated_at,
      messages: activeConv.messages,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `netmapper-chat-${activeConv.id}-${today}.json`;
    a.click();
    URL.revokeObjectURL(url);
    pushToast('Export complete', 'success');
  }, [activeConv, pushToast]);

  // ---------------------------------------------------------------------------
  // Handle example prompt click - create a conversation then send
  // ---------------------------------------------------------------------------
  const handleExamplePrompt = useCallback(
    async (prompt: string) => {
      // Need to pick a provider first
      const connected = aiConfigs.filter((c) => c.is_active && c.has_key);
      if (connected.length === 0) {
        setPickerOpen(true);
        return;
      }
      // Auto-pick the first connected provider
      const cfg = connected[0];
      try {
        const conv = await aiChatApi.create({
          provider: cfg.provider as AIProvider,
          model: cfg.model ?? undefined,
        });
        setConversations((prev) => [conv, ...prev]);
        // Load the conversation then send the prompt
        const detail = await aiChatApi.get(conv.id);
        setActiveConv(detail);
        setQueuedPrompt(prompt);
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : 'Failed to create conversation');
      }
    },
    [aiConfigs]
  );

  // ---------------------------------------------------------------------------
  // Build the display message list - exclude tool-role messages from the main
  // list; they surface as Chips on the adjacent assistant bubble.
  // ---------------------------------------------------------------------------
  const displayMessages: AIMessageResponse[] = activeConv
    ? activeConv.messages.filter((m) => m.role !== 'tool')
    : [];

  // Build a map from assistant message id -> preceding tool messages for chip display
  const toolMsgsByAssistantIdx = useMemo((): Map<number, AIMessageResponse[]> => {
    if (!activeConv) return new Map();
    const result = new Map<number, AIMessageResponse[]>();
    const all = activeConv.messages;
    for (let i = 0; i < all.length; i++) {
      if (all[i].role === 'assistant') {
        const tools: AIMessageResponse[] = [];
        let j = i - 1;
        while (j >= 0 && all[j].role === 'tool') {
          tools.unshift(all[j]);
          j--;
        }
        if (tools.length > 0) result.set(all[i].id, tools);
      }
    }
    return result;
  }, [activeConv]);

  // ---------------------------------------------------------------------------
  // Render the empty state (no conversation selected)
  // ---------------------------------------------------------------------------
  const renderEmptyState = () => (
    <Box
      sx={{
        flexGrow: 1,
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        gap: 2,
        p: 4,
        color: 'text.secondary',
      }}
    >
      <Typography variant="h6">Select a conversation or start a new one</Typography>
      <Typography variant="body2">Try one of these prompts:</Typography>
      <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', justifyContent: 'center' }}>
        {EXAMPLE_PROMPTS.map((p) => (
          <Button
            key={p}
            variant="outlined"
            size="small"
            onClick={() => handleExamplePrompt(p)}
            aria-label={`Start with prompt: ${p}`}
          >
            {p}
          </Button>
        ))}
      </Box>
    </Box>
  );

  // ---------------------------------------------------------------------------
  // Render the message panel
  // ---------------------------------------------------------------------------
  const renderMessagePanel = () => {
    if (activeLoading) {
      return (
        <Box sx={{ flexGrow: 1, p: 2 }}>
          <Skeleton variant="text" height={40} />
          <Skeleton variant="text" height={40} width="60%" />
          <Skeleton variant="rectangular" height={120} sx={{ mt: 1 }} />
        </Box>
      );
    }
    if (!activeConv) {
      return renderEmptyState();
    }

    return (
      <>
        {/* Toolbar */}
        <Box
          sx={{
            px: 2,
            py: 1,
            borderBottom: 1,
            borderColor: 'divider',
            display: 'flex',
            alignItems: 'center',
            gap: 1,
          }}
        >
          <Typography variant="subtitle1" sx={{ flexGrow: 1 }} noWrap>
            {activeConv.title ?? 'Untitled'}
          </Typography>
          <Chip label={activeConv.provider} size="small" variant="outlined" />
          {activeConv.model && (
            <Chip label={activeConv.model} size="small" variant="outlined" />
          )}
          <Tooltip title={copyDone ? 'Copied!' : 'Copy conversation as markdown'}>
            <IconButton size="small" onClick={handleCopyMarkdown} aria-label="Copy conversation as markdown">
              <CopyIcon fontSize="small" />
            </IconButton>
          </Tooltip>
          <Tooltip title="Export conversation">
            <IconButton
              size="small"
              onClick={(e) => setExportAnchorEl(e.currentTarget)}
              aria-label="Export conversation"
              aria-controls={exportMenuOpen ? 'export-menu' : undefined}
              aria-haspopup="true"
              aria-expanded={exportMenuOpen ? 'true' : undefined}
            >
              <ExportIcon fontSize="small" />
            </IconButton>
          </Tooltip>
          <Menu
            id="export-menu"
            anchorEl={exportAnchorEl}
            open={exportMenuOpen}
            onClose={() => setExportAnchorEl(null)}
            anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }}
            transformOrigin={{ vertical: 'top', horizontal: 'right' }}
          >
            <MenuItem onClick={handleExportMarkdown}>Export as Markdown</MenuItem>
            <MenuItem onClick={handleExportJson}>Export as JSON</MenuItem>
          </Menu>
          {/* HTML export download button */}
          <AIChatExportButton
            conversationId={activeConv.id}
            title={activeConv.title}
          />
          <Tooltip title="Delete conversation">
            <IconButton
              size="small"
              color="error"
              onClick={() => setDeleteTarget(activeConv.id)}
              aria-label="Delete active conversation"
            >
              <DeleteIcon fontSize="small" />
            </IconButton>
          </Tooltip>
        </Box>
        {/* Message list - aria-live so screen readers announce
            new assistant replies as they are appended to the conversation. */}
        <Box
          sx={{
            flexGrow: 1,
            overflowY: 'auto',
            px: 2,
            py: 1,
          }}
          aria-label="Message list"
          aria-live="polite"
          aria-relevant="additions"
        >
          {displayMessages.map((msg) => (
            <MessageBubble
              key={msg.id}
              message={msg}
              toolMessages={toolMsgsByAssistantIdx.get(msg.id)}
            />
          ))}
          {/* Optimistic pending user message */}
          {pendingUserMsg && (
            <MessageBubble
              message={{
                id: -1,
                conversation_id: activeConv.id,
                role: 'user',
                content: pendingUserMsg,
                tool_calls_json: null,
                created_at: new Date().toISOString(),
              }}
            />
          )}
          {/* Skeleton while awaiting assistant reply */}
          {sending && (
            <Box sx={{ display: 'flex', justifyContent: 'flex-start', mb: 1.5 }}>
              <Box sx={{ maxWidth: '80%' }}>
                <Paper elevation={0} sx={{ px: 1.5, py: 1, bgcolor: 'action.hover', borderRadius: 2 }}>
                  <Skeleton variant="text" width={240} />
                  <Skeleton variant="text" width={180} />
                  <Skeleton variant="text" width={120} />
                </Paper>
              </Box>
            </Box>
          )}
          <div ref={bottomRef} />
        </Box>
        {/* Input area */}
        <Box
          sx={{
            px: 2,
            py: 1.5,
            borderTop: 1,
            borderColor: 'divider',
            display: 'flex',
            gap: 1,
            alignItems: 'flex-end',
          }}
        >
          {/* Template insert menu - appends selected body to input */}
          <AiPromptInsertMenu
            onInsert={(body) => setInputValue((curr) => curr + body)}
          />
          <TextField
            fullWidth
            multiline
            maxRows={6}
            size="small"
            placeholder="Ask about your network..."
            value={inputValue}
            onChange={(e) => setInputValue(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault();
                void handleSend();
              }
            }}
            disabled={sending}
            helperText={`${inputValue.length}/4000`}
            slotProps={{
              htmlInput: {
                'aria-label': 'Message input',
                maxLength: 4000,
              },

              formHelperText: { sx: { textAlign: 'right', mr: 0 } }
            }} />
          <Tooltip title="Send message (Enter)">
            <span>
              <IconButton
                color="primary"
                onClick={() => void handleSend()}
                disabled={sending || !inputValue.trim()}
                aria-label="Send message"
                sx={{ mb: 2.5 }}
              >
                {sending ? <CircularProgress size={20} /> : <SendIcon />}
              </IconButton>
            </span>
          </Tooltip>
        </Box>
      </>
    );
  };

  // ---------------------------------------------------------------------------
  // Page layout
  // ---------------------------------------------------------------------------
  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', height: 'calc(100vh - 80px)' }}>
      <Box sx={{ px: 2, py: 1.5, display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <Typography variant="h4" component="h1">
          AI Chat
        </Typography>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
          <PageSettingsLink
            target="ai-settings"
            label="Open AI Settings"
            size="small"
          />
          <Tooltip title="Page help and tour">
            <IconButton
              onClick={() => setHelpOpen(true)}
              aria-label="Open AI Chat help"
              size="small"
            >
              <HelpIcon />
            </IconButton>
          </Tooltip>
        </Box>
      </Box>

      <Typography
        variant="caption"
        color="text.secondary"
        sx={{ px: 2, pb: 1, display: 'block' }}
      >
        AI responses can be inaccurate or incomplete. Verify important results
        before acting on them - use of AI suggestions is at your own
        responsibility.
      </Typography>

      {convError && (
        <Alert severity="error" sx={{ mx: 2, mb: 1 }} onClose={() => setConvError(null)}>
          {convError}
        </Alert>
      )}

      <Box sx={{ flexGrow: 1, display: 'flex', overflow: 'hidden', border: 1, borderColor: 'divider', mx: 1, borderRadius: 1 }}>
        {/* Left rail - desktop only */}
        {isDesktop && (
          <ConversationRail
            conversations={conversations}
            activeId={activeConv?.id ?? null}
            onSelect={selectConversation}
            onNew={openProviderPicker}
            onDelete={(id) => setDeleteTarget(id)}
            onPinChanged={handlePinChanged}
            loading={convLoading}
            searchValue={searchValue}
            onSearchChange={setSearchValue}
            onSearch={handleSearch}
            searchHits={searchHits}
            searchLoading={searchLoading}
            onSearchSelect={handleSearchSelect}
          />
        )}

        {/* Mobile: show new button when no active conversation */}
        {!isDesktop && !activeConv && (
          <Box sx={{ p: 1, borderBottom: 1, borderColor: 'divider' }}>
            <Button
              size="small"
              variant="outlined"
              startIcon={<AddIcon />}
              onClick={openProviderPicker}
            >
              New conversation
            </Button>
          </Box>
        )}

        {/* Right: message panel */}
        <Box
          sx={{
            flexGrow: 1,
            display: 'flex',
            flexDirection: 'column',
            overflow: 'hidden',
          }}
        >
          {renderMessagePanel()}
        </Box>
      </Box>

      <Divider />

      {/* Error snackbar */}
      {errorMsg && (
        <Alert
          severity="error"
          onClose={() => setErrorMsg(null)}
          sx={{ position: 'fixed', bottom: 16, left: '50%', transform: 'translateX(-50%)', zIndex: 9999, minWidth: 280 }}
        >
          {errorMsg}
        </Alert>
      )}

      {/* Provider picker */}
      <ProviderPickerDialog
        open={pickerOpen}
        configs={aiConfigs}
        onSelect={handleProviderSelect}
        onClose={() => setPickerOpen(false)}
        onNavigateSettings={() => {
          setPickerOpen(false);
          window.location.hash = '#/ai-settings';
        }}
      />

      {/* Delete confirm */}
      <DeleteConfirmDialog
        open={deleteTarget !== null}
        onConfirm={confirmDelete}
        onClose={() => setDeleteTarget(null)}
      />

      {/* Context help drawer */}
      <ContextHelpDrawer
        open={helpOpen}
        page="ai-chat"
        onClose={() => setHelpOpen(false)}
        onStartTour={() => setTourActive(true)}
        hasTour={aiChatTourSteps.length > 0}
      />

      {/* Page tour */}
      {tourActive && aiChatTourSteps.length > 0 && (
        <PageTour
          steps={aiChatTourSteps}
          pageKey="ai-chat"
          onClose={() => setTourActive(false)}
        />
      )}
    </Box>
  );
};
