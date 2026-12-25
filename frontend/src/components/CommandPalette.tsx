// Command palette - opened via Ctrl+K / Cmd+K.
// Supports page navigation, action commands, ? / ai: AI passthrough,
// and search: live conversation search.
//
// MUI Dialog unmounts children by default (keepMounted=false) so
// CommandPaletteInner's state resets naturally each time the palette opens.

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Box,
  Chip,
  CircularProgress,
  Dialog,
  DialogContent,
  List,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  TextField,
  Typography,
} from '@mui/material';
import {
  AdminPanelSettings as AdminIcon,
  BarChart as StatisticsIcon,
  Brightness4 as ThemeIcon,
  Chat as AIChatIcon,
  Dashboard as DashboardIcon,
  Devices as DevicesIcon,
  Description as LegalIcon,
  Help as HelpIcon,
  Hub as NeighborsIcon,
  Lan as DhcpIcon,
  Logout as LogoutIcon,
  NotificationsActive as AlertsIcon,
  PlayArrow as ScanIcon,
  Router as SwitchesIcon,
  SmartToy as AskAIIcon,
  AccountTree as TopologyIcon,
  Search as SearchIcon,
  Settings as SettingsIcon,
  Build as ToolsIcon,
} from '@mui/icons-material';
import { setPendingAiQuery } from '../services/aiHandoff';
import { aiChatApi } from '../services/api';
import type { AISearchHit, PermissionKey } from '../types';
import { usePermissions } from '../hooks/usePermissions';
import { extensions, type ExtensionContext } from '../extensions';

interface Command {
  id: string;
  label: string;
  icon?: React.ReactNode;
  keywords?: string[];
  adminOnly?: boolean;
  /** Permission the command needs; it is hidden without it. */
  requires?: PermissionKey;
  action: () => void;
}

export interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onNavigate: (page: string) => void;
  onTriggerScan: () => void;
  onToggleTheme: (() => void) | null;
  onLogout: () => void;
  userRole?: string;
  /** Context for commands contributed by an edition module. */
  extensionContext?: ExtensionContext;
  /** False hides the Tools command (no `tools:run`). Defaults to true. */
  canRunTools?: boolean;
}

// Detect whether the query is an AI passthrough (starts with ? or ai:).
// Returns { isAi: true, question: string } when matched.
function parseAiQuery(raw: string): { isAi: true; question: string } | { isAi: false } {
  const trimmed = raw.trimStart();
  const qMatch = /^\?\s*/i.exec(trimmed);
  if (qMatch) {
    return { isAi: true, question: trimmed.slice(qMatch[0].length) };
  }
  const aiMatch = /^ai:\s*/i.exec(trimmed);
  if (aiMatch) {
    return { isAi: true, question: trimmed.slice(aiMatch[0].length) };
  }
  return { isAi: false };
}

// Detect the search: prefix.
// Returns { isSearch: true, q: string } when matched.
function parseSearchQuery(raw: string): { isSearch: true; q: string } | { isSearch: false } {
  const trimmed = raw.trimStart();
  const m = /^search:\s*/i.exec(trimmed);
  if (m) {
    return { isSearch: true, q: trimmed.slice(m[0].length) };
  }
  return { isSearch: false };
}

const SEARCH_DEBOUNCE_MS = 300;

// Inner stateful content - mounted fresh each open because MUI Dialog
// uses keepMounted=false by default, which unmounts children on close.
interface InnerProps {
  commands: Command[];
  onClose: () => void;
  onNavigate: (page: string) => void;
}

const CommandPaletteInner: React.FC<InnerProps> = ({ commands, onClose, onNavigate }) => {
  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);

  // search: prefix state.
  // searchResultsFor tracks which query the current hits correspond to.
  // Loading is derived: if isSearchMode and the visible query differs from
  // the resolved query, a fetch is in-flight.  This avoids synchronous
  // setState calls inside effect bodies (react-hooks/set-state-in-effect).
  const [searchHits, setSearchHits] = useState<AISearchHit[]>([]);
  const [searchResultsFor, setSearchResultsFor] = useState('');
  const searchTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  // The "?" / "ai:" and "search:" prefixes lead to AI Chat, which needs
  // ai:query. Without it the text is a plain command filter.
  const { can } = usePermissions();
  const aiAllowed = can('ai:query');
  const aiParsed = useMemo(
    () => (aiAllowed ? parseAiQuery(query) : ({ isAi: false } as const)),
    [query, aiAllowed],
  );
  const searchParsed = useMemo(
    () => (aiAllowed ? parseSearchQuery(query) : ({ isSearch: false } as const)),
    [query, aiAllowed],
  );

  const isSearchMode = searchParsed.isSearch && !aiParsed.isAi;
  const activeSearchQ = isSearchMode && searchParsed.isSearch ? searchParsed.q.trim() : '';

  // Debounced search: prefix API call.
  // All setState calls are inside async callbacks, never synchronously in the
  // effect body - satisfying react-hooks/set-state-in-effect.
  useEffect(() => {
    if (!isSearchMode || !activeSearchQ) return;
    let cancelled = false;
    if (searchTimerRef.current) clearTimeout(searchTimerRef.current);
    searchTimerRef.current = setTimeout(() => {
      aiChatApi
        .search(activeSearchQ, 10)
        .then((hits) => {
          if (!cancelled) {
            setSearchHits(hits);
            setSearchResultsFor(activeSearchQ);
          }
        })
        .catch(() => {
          if (!cancelled) {
            setSearchHits([]);
            setSearchResultsFor(activeSearchQ);
          }
        });
    }, SEARCH_DEBOUNCE_MS);
    return () => { cancelled = true; };
  }, [isSearchMode, activeSearchQ]);

  // Derive display-safe values.
  // Loading = search mode is active, a real query exists, and the results
  // haven't caught up yet (the resolved query differs from what's typed).
  const displaySearchHits = isSearchMode ? searchHits : [];
  const displaySearchLoading = isSearchMode && Boolean(activeSearchQ) && searchResultsFor !== activeSearchQ;

  // Cleanup debounce timer on unmount.
  useEffect(() => {
    return () => {
      if (searchTimerRef.current) clearTimeout(searchTimerRef.current);
    };
  }, []);

  const filtered = useMemo(() => {
    if (aiParsed.isAi || isSearchMode) return [];
    if (!query) return commands;
    const q = query.toLowerCase();
    return commands.filter(
      (cmd) =>
        cmd.label.toLowerCase().includes(q) ||
        (cmd.keywords ?? []).some((k) => k.toLowerCase().includes(q))
    );
  }, [commands, query, aiParsed, isSearchMode]);

  const handleQueryChange = (newQuery: string) => {
    setQuery(newQuery);
    setSelectedIndex(0);
  };

  const handleAiAction = useCallback(() => {
    if (!aiParsed.isAi) return;
    const question = aiParsed.question.trim();
    if (question) {
      setPendingAiQuery(question);
    }
    onNavigate('ai-chat');
    onClose();
  }, [aiParsed, onNavigate, onClose]);

  const handleSearchHitSelect = useCallback(
    (hit: AISearchHit) => {
      // Navigate to AI Chat - the page will select the conversation by id.
      // Store conversation id in a URL hash param isn't available; navigate
      // and let the user click in the conversation list. If the search
      // result is just the title match, navigate and the user selects it.
      // For full deep-link, we could extend aiHandoff - but that is out of
      // scope here. We navigate to ai-chat and close the palette.
      void hit; // reference to suppress lint
      onNavigate('ai-chat');
      onClose();
    },
    [onNavigate, onClose],
  );

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (aiParsed.isAi || isSearchMode) return;
      setSelectedIndex((i) => Math.min(i + 1, filtered.length - 1));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (aiParsed.isAi || isSearchMode) return;
      setSelectedIndex((i) => Math.max(i - 1, 0));
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (aiParsed.isAi) {
        handleAiAction();
      } else if (isSearchMode && displaySearchHits.length > 0) {
        handleSearchHitSelect(displaySearchHits[0]);
      } else {
        filtered[selectedIndex]?.action();
      }
    } else if (e.key === 'Escape') {
      onClose();
    }
  };

  return (
    <DialogContent sx={{ p: 0 }}>
      <Box sx={{ px: 2, pt: 2 }}>
        <TextField
          fullWidth
          autoFocus
          placeholder={
            aiAllowed
              ? 'Type to search pages, actions... (? or ai: to ask AI, search: to search chats)'
              : 'Type to search pages, actions...'
          }
          value={query}
          onChange={(e) => handleQueryChange(e.target.value)}
          onKeyDown={handleKeyDown}
          size="small"
          slotProps={{
            htmlInput: { 'aria-label': 'Command palette search' }
          }}
        />
      </Box>
      <List sx={{ overflowY: 'auto', maxHeight: '50vh', pb: 1 }}>
        {/* search: prefix mode */}
        {isSearchMode ? (
          <>
            {displaySearchLoading && (
              <Box sx={{ px: 2, py: 1.5, display: 'flex', alignItems: 'center', gap: 1 }}>
                <CircularProgress size={16} />
                <Typography variant="body2" sx={{
                  color: "text.secondary"
                }}>
                  Searching conversations...
                </Typography>
              </Box>
            )}
            {!displaySearchLoading && displaySearchHits.length === 0 && searchParsed.isSearch && searchParsed.q.trim() && (
              <Box sx={{ px: 2, py: 2 }}>
                <Typography variant="body2" sx={{
                  color: "text.secondary"
                }}>
                  No conversations matched &quot;{searchParsed.isSearch ? searchParsed.q : ''}&quot;
                </Typography>
              </Box>
            )}
            {!displaySearchLoading && searchParsed.isSearch && !searchParsed.q.trim() && (
              <Box sx={{ px: 2, py: 1.5 }}>
                <Typography variant="body2" sx={{
                  color: "text.secondary"
                }}>
                  Type after &quot;search:&quot; to search AI conversations...
                </Typography>
              </Box>
            )}
            {displaySearchHits.map((hit) => (
              <ListItemButton
                key={`${hit.conversation_id}-${hit.message_id ?? 'title'}`}
                onClick={() => handleSearchHitSelect(hit)}
              >
                <ListItemIcon sx={{ minWidth: 36 }}>
                  <SearchIcon fontSize="small" color="action" />
                </ListItemIcon>
                <ListItemText
                  primary={hit.conversation_title ?? 'Untitled'}
                  secondary={hit.snippet}
                  slotProps={{
                    secondary: { noWrap: true }
                  }}
                />
                <Chip
                  label={hit.matched_in}
                  size="small"
                  variant="outlined"
                  sx={{ height: 18, fontSize: 10, ml: 0.5 }}
                />
              </ListItemButton>
            ))}
          </>
        ) : aiParsed.isAi ? (
          <ListItemButton
            selected
            onClick={handleAiAction}
          >
            <ListItemIcon sx={{ minWidth: 36 }}>
              <AskAIIcon fontSize="small" color="primary" />
            </ListItemIcon>
            <ListItemText
              primary={`Ask AI: ${aiParsed.question || '...'}`}
              secondary="Press Enter to open AI Chat"
            />
          </ListItemButton>
        ) : (
          <>
            {filtered.length === 0 && (
              <Box sx={{ px: 2, py: 2 }}>
                <Typography variant="body2" sx={{
                  color: "text.secondary"
                }}>
                  No results for &quot;{query}&quot;
                </Typography>
              </Box>
            )}
            {filtered.map((cmd, idx) => (
              <ListItemButton
                key={cmd.id}
                selected={idx === selectedIndex}
                onClick={cmd.action}
                onMouseEnter={() => setSelectedIndex(idx)}
              >
                {cmd.icon && <ListItemIcon sx={{ minWidth: 36 }}>{cmd.icon}</ListItemIcon>}
                <ListItemText primary={cmd.label} />
              </ListItemButton>
            ))}
          </>
        )}
      </List>
    </DialogContent>
  );
};

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  open,
  onClose,
  onNavigate,
  onTriggerScan,
  onToggleTheme,
  onLogout,
  userRole,
  extensionContext,
  canRunTools = true,
}) => {
  const { can } = usePermissions();
  const navigate = useCallback(
    (page: string) => {
      onNavigate(page);
      onClose();
    },
    [onNavigate, onClose]
  );

  const commands = useMemo((): Command[] => {
    const legal: Command[] = [
      {
        id: 'legal',
        label: 'Legal Documents',
        icon: <LegalIcon fontSize="small" />,
        keywords: ['terms', 'privacy', 'policy', 'tos'],
        action: () => navigate('legal'),
      },
    ];
    const fromExtensions: Command[] = extensionContext
      ? extensions.commands.map((cmd) => ({
          id: cmd.id,
          label: cmd.label,
          icon: cmd.icon,
          keywords: cmd.keywords,
          adminOnly: cmd.adminOnly,
          action: () => {
            cmd.run(extensionContext);
            onClose();
          },
        }))
      : [];

    const base: Command[] = [
      {
        id: 'dashboard',
        label: 'Dashboard',
        icon: <DashboardIcon fontSize="small" />,
        keywords: ['home', 'overview', 'stats'],
        action: () => navigate('dashboard'),
      },
      {
        id: 'statistics',
        label: 'Statistics',
        icon: <StatisticsIcon fontSize="small" />,
        keywords: ['charts', 'graphs', 'analytics'],
        action: () => navigate('statistics'),
      },
      {
        id: 'devices',
        label: 'Devices',
        icon: <DevicesIcon fontSize="small" />,
        keywords: ['hosts', 'computers', 'endpoints'],
        action: () => navigate('devices'),
      },
      {
        id: 'switches',
        label: 'Switches',
        icon: <SwitchesIcon fontSize="small" />,
        keywords: ['router', 'network', 'equipment'],
        action: () => navigate('switches'),
      },
      {
        id: 'neighbors',
        label: 'Neighbors',
        icon: <NeighborsIcon fontSize="small" />,
        keywords: ['lldp', 'cdp', 'adjacency'],
        action: () => navigate('neighbors'),
      },
      {
        id: 'topology',
        label: 'Topology',
        icon: <TopologyIcon fontSize="small" />,
        keywords: ['map', 'graph', 'network view'],
        action: () => navigate('topology'),
      },
      {
        id: 'alerts',
        label: 'Alerts',
        icon: <AlertsIcon fontSize="small" />,
        keywords: ['notifications', 'warnings', 'events'],
        action: () => navigate('alerts'),
      },
      {
        id: 'tools',
        label: 'Tools',
        icon: <ToolsIcon fontSize="small" />,
        keywords: ['ping', 'traceroute', 'diagnostic'],
        action: () => navigate('tools'),
      },
      {
        id: 'dhcp',
        label: 'DHCP',
        icon: <DhcpIcon fontSize="small" />,
        keywords: ['ip leases', 'dhcp leases'],
        action: () => navigate('dhcp'),
      },
      {
        id: 'ai-chat',
        label: 'AI Chat',
        icon: <AIChatIcon fontSize="small" />,
        keywords: ['ai', 'chat', 'assistant', 'llm'],
        requires: 'ai:query',
        action: () => navigate('ai-chat'),
      },
      {
        id: 'settings',
        label: 'Settings',
        icon: <SettingsIcon fontSize="small" />,
        keywords: ['config', 'preferences', 'schedules'],
        action: () => navigate('settings'),
      },
      {
        id: 'help',
        label: 'Help',
        icon: <HelpIcon fontSize="small" />,
        keywords: ['docs', 'documentation', 'support'],
        action: () => navigate('help'),
      },
      {
        id: 'admin',
        label: 'Admin',
        icon: <AdminIcon fontSize="small" />,
        keywords: ['users', 'roles', 'administration'],
        adminOnly: true,
        action: () => navigate('admin'),
      },
      {
        id: 'run-scan',
        label: 'Run scan now',
        icon: <ScanIcon fontSize="small" />,
        keywords: ['scan', 'discover', 'probe'],
        requires: 'scan:trigger',
        action: () => {
          onTriggerScan();
          onClose();
        },
      },
      ...(onToggleTheme
        ? [
            {
              id: 'toggle-theme',
              label: 'Toggle theme',
              icon: <ThemeIcon fontSize="small" />,
              keywords: ['dark mode', 'light mode', 'theme'],
              action: () => {
                onToggleTheme();
                onClose();
              },
            } satisfies Command,
          ]
        : []),
      {
        id: 'logout',
        label: 'Logout',
        icon: <LogoutIcon fontSize="small" />,
        keywords: ['sign out', 'exit', 'log off'],
        action: () => {
          onLogout();
          onClose();
        },
      },
    ];

    return [...base, ...legal, ...fromExtensions]
      .filter((cmd) => !cmd.adminOnly || userRole === 'admin')
      .filter((cmd) => canRunTools || cmd.id !== 'tools')
      .filter((cmd) => !cmd.requires || can(cmd.requires));
  }, [navigate, onTriggerScan, onToggleTheme, onLogout, onClose, userRole, extensionContext, canRunTools, can]);

  return (
    <Dialog
      open={open}
      onClose={onClose}
      maxWidth="sm"
      fullWidth
      slotProps={{
        paper: {
          sx: {
            position: 'fixed',
            top: '10vh',
            // xs: full-width with small margin so the palette is usable at 360px.
            // sm+: centred at maxWidth="sm" with no forced margin.
            m: { xs: 1, sm: 0 },
            maxHeight: '70vh',
            width: { xs: 'calc(100% - 16px)', sm: undefined },
          },
        }
      }}
    >
      <CommandPaletteInner commands={commands} onClose={onClose} onNavigate={onNavigate} />
    </Dialog>
  );
};
