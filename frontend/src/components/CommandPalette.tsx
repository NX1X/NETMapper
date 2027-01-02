// Command palette and global search.
//
// Opens with Ctrl+K / Cmd+K anywhere, or "/" when the focus is not in a
// text field (App.tsx). One box finds:
// - actions ("Run scan now", "Add switch", theme, density, ...),
// - pages and settings,
// - data from GET /search: switches, devices, ports, VLANs and alerts,
// - recent items (shown before the user types).
// The "?" / "ai:" prefix hands a question to AI Chat, and "search:" searches
// AI conversations; both need ai:query.
//
// Every entry the user cannot use is hidden (usePermissions). Display only:
// the API checks every request.
//
// Accessibility: the input is a combobox that owns a listbox. Arrow keys,
// Home and End move the active option (aria-activedescendant); Enter runs
// it; Escape closes the palette and MUI Dialog returns the focus to where
// it was. Results are grouped (role="group" with a label), and a polite
// live region reads the result count.
//
// MUI Dialog unmounts its children on close, so CommandPaletteInner starts
// fresh each time the palette opens.

import React, {
  Suspense,
  lazy,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';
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
  ListSubheader,
  TextField,
  Typography,
} from '@mui/material';
import {
  AccountTree as TopologyIcon,
  Add as AddIcon,
  AdminPanelSettings as AdminIcon,
  Archive as RetiredIcon,
  BarChart as StatisticsIcon,
  Brightness4 as ThemeIcon,
  BugReport as AnomalyIcon,
  Build as ToolsIcon,
  Chat as AIChatIcon,
  Dashboard as DashboardIcon,
  Description as LegalIcon,
  Devices as DevicesIcon,
  DensityMedium as ComfortableIcon,
  DensitySmall as CompactIcon,
  Event as SchedulesIcon,
  Help as HelpIcon,
  History as RecentIcon,
  Hub as NeighborsIcon,
  Lan as DhcpIcon,
  Lock as SecurityIcon,
  Logout as LogoutIcon,
  NotificationsActive as AlertsIcon,
  Notes as LogsIcon,
  PlayArrow as ScanIcon,
  Psychology as AISettingsIcon,
  Router as SwitchesIcon,
  Search as SearchIcon,
  Settings as SettingsIcon,
  SettingsEthernet as PortIcon,
  Shield as PrivacyIcon,
  SmartToy as AskAIIcon,
  Storage as DhcpSourcesIcon,
  ViewWeek as VlanIcon,
  WarningAmber as AlertHitIcon,
} from '@mui/icons-material';
import { setPendingAiQuery } from '../services/aiHandoff';
import { aiChatApi, deviceApi } from '../services/api';
import { requestAddSwitch } from '../services/paletteHandoff';
import {
  SEARCH_MAX_LENGTH,
  SEARCH_MIN_LENGTH,
  searchApi,
  type SearchHit,
  type SearchHitType,
} from '../services/searchApi';
import type { AISearchHit, Device, PermissionKey } from '../types';
import { usePermissions } from '../hooks/usePermissions';
import { useDensity } from '../hooks/useDensity';
import { useExtensions, type ExtensionContext } from '../extensions';
import { MONO_CLASS } from '../theme/tokens';
import { loadRecent, pushRecent, type RecentItem } from '../utils/paletteRecent';

// Loaded on first use: the palette is part of the first bundle.
const DeviceTimelineDrawer = lazy(() =>
  import('./DeviceTimelineDrawer').then((m) => ({ default: m.DeviceTimelineDrawer })),
);

// Read by screen readers, not shown.
const visuallyHidden = {
  border: 0,
  clip: 'rect(0 0 0 0)',
  height: '1px',
  margin: '-1px',
  overflow: 'hidden',
  padding: 0,
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: '1px',
} as const;

type CommandGroup = 'Actions' | 'Pages' | 'Settings';

interface Command {
  id: string;
  label: string;
  group: CommandGroup;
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
  /** Signed-in user; keys the recent items. No recent items without it. */
  username?: string;
  /** Opens the detail page of a switch. Without it, a switch opens the Switches page. */
  onOpenSwitch?: (switchId: number) => void;
  /** Context for commands contributed by an edition module. */
  extensionContext?: ExtensionContext;
  /** False hides the Tools command (no `tools:run`). Defaults to true. */
  canRunTools?: boolean;
}

// Detect whether the query is an AI passthrough (starts with ? or ai:).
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

// Detect the search: prefix (AI conversation search).
function parseSearchQuery(raw: string): { isSearch: true; q: string } | { isSearch: false } {
  const trimmed = raw.trimStart();
  const m = /^search:\s*/i.exec(trimmed);
  if (m) {
    return { isSearch: true, q: trimmed.slice(m[0].length) };
  }
  return { isSearch: false };
}

/** Wait this long after the last key before asking the server. */
export const SEARCH_DEBOUNCE_MS = 250;

const HIT_GROUP: Record<SearchHitType, string> = {
  switch: 'Switches',
  device: 'Devices',
  port: 'Ports',
  vlan: 'VLANs',
  alert: 'Alerts',
};

/** Permission needed to open a hit of each type (same as GET /search). */
const HIT_PERMISSION: Record<SearchHitType, PermissionKey> = {
  switch: 'switches:read',
  port: 'switches:read',
  device: 'devices:read',
  vlan: 'devices:read',
  alert: 'alerts:read',
};

const HIT_ICON: Record<SearchHitType, React.ReactNode> = {
  switch: <SwitchesIcon fontSize="small" />,
  device: <DevicesIcon fontSize="small" />,
  port: <PortIcon fontSize="small" />,
  vlan: <VlanIcon fontSize="small" />,
  alert: <AlertHitIcon fontSize="small" />,
};

const Mono: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <Box component="span" className={MONO_CLASS}>
    {children}
  </Box>
);

// Secondary line of a hit: addresses in the mono face, text in the body face.
function hitSecondary(hit: SearchHit): React.ReactNode {
  const parts: React.ReactNode[] = [];
  if (hit.type === 'device') {
    if (hit.mac_address) parts.push(<Mono key="mac">{hit.mac_address}</Mono>);
    if (hit.ip_address && hit.ip_address !== hit.label) {
      parts.push(<Mono key="ip">{hit.ip_address}</Mono>);
    }
    if (hit.detail) parts.push(<span key="d">{hit.detail}</span>);
  } else if (hit.type === 'switch') {
    if (hit.ip_address) parts.push(<Mono key="ip">{hit.ip_address}</Mono>);
    if (hit.detail) parts.push(<span key="d">{hit.detail}</span>);
  } else if (hit.detail) {
    parts.push(<span key="d">{hit.detail}</span>);
  }
  if (parts.length === 0) return undefined;
  return parts.flatMap((p, i) => (i === 0 ? [p] : [<span key={`s${i}`}> - </span>, p]));
}

// Primary label of a hit: ports, and devices known only by address, are mono.
function hitPrimary(hit: SearchHit): React.ReactNode {
  const monoLabel =
    hit.type === 'port' ||
    (hit.type === 'device' && (hit.label === hit.ip_address || hit.label === hit.mac_address));
  return monoLabel ? <Mono>{hit.label}</Mono> : hit.label;
}

/** One selectable row of the listbox. */
interface PaletteItem {
  key: string;
  group: string;
  primary: React.ReactNode;
  secondary?: React.ReactNode;
  /** Plain text for the accessible name. */
  text: string;
  icon?: React.ReactNode;
  chip?: string;
  run: () => void;
}

interface InnerProps {
  commands: Command[];
  onClose: () => void;
  onNavigate: (page: string) => void;
  onOpenHit: (hit: SearchHit) => void;
  username?: string;
}

const CommandPaletteInner: React.FC<InnerProps> = ({
  commands,
  onClose,
  onNavigate,
  onOpenHit,
  username,
}) => {
  const baseId = useId();
  const listboxId = `${baseId}-listbox`;
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const listRef = useRef<HTMLDivElement | null>(null);

  const { can } = usePermissions();
  const aiAllowed = can('ai:query');
  const canSearchData = can('switches:read') || can('devices:read') || can('alerts:read');

  const aiParsed = useMemo(
    () => (aiAllowed ? parseAiQuery(query) : ({ isAi: false } as const)),
    [query, aiAllowed],
  );
  const chatSearchParsed = useMemo(
    () => (aiAllowed ? parseSearchQuery(query) : ({ isSearch: false } as const)),
    [query, aiAllowed],
  );
  const isChatSearch = chatSearchParsed.isSearch && !aiParsed.isAi;
  const chatSearchQ = isChatSearch && chatSearchParsed.isSearch ? chatSearchParsed.q.trim() : '';

  // Plain text (no prefix) of 2+ characters searches the inventory.
  const dataQ =
    !aiParsed.isAi && !isChatSearch && canSearchData ? query.trim().slice(0, SEARCH_MAX_LENGTH) : '';
  const wantsData = dataQ.length >= SEARCH_MIN_LENGTH;

  // Results are stored with the query they answer. Loading is derived (the
  // answered query differs from the typed one), so no setState runs in an
  // effect body (react-hooks/set-state-in-effect).
  const [dataResult, setDataResult] = useState<{ q: string; hits: SearchHit[]; failed: boolean }>({
    q: '',
    hits: [],
    failed: false,
  });
  const [chatResult, setChatResult] = useState<{ q: string; hits: AISearchHit[] }>({
    q: '',
    hits: [],
  });

  // Inventory search: debounced, and a newer query aborts the older request.
  useEffect(() => {
    if (!wantsData) return;
    const controller = new AbortController();
    const timer = setTimeout(() => {
      searchApi
        .search(dataQ, controller.signal)
        .then((res) => setDataResult({ q: dataQ, hits: res.results, failed: false }))
        .catch((err: unknown) => {
          if (controller.signal.aborted) return;
          void err;
          setDataResult({ q: dataQ, hits: [], failed: true });
        });
    }, SEARCH_DEBOUNCE_MS);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [dataQ, wantsData]);

  // AI conversation search (search: prefix).
  useEffect(() => {
    if (!isChatSearch || !chatSearchQ) return;
    let cancelled = false;
    const timer = setTimeout(() => {
      aiChatApi
        .search(chatSearchQ, 10)
        .then((hits) => {
          if (!cancelled) setChatResult({ q: chatSearchQ, hits });
        })
        .catch(() => {
          if (!cancelled) setChatResult({ q: chatSearchQ, hits: [] });
        });
    }, SEARCH_DEBOUNCE_MS);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [isChatSearch, chatSearchQ]);

  const dataLoading = wantsData && dataResult.q !== dataQ;
  const dataHits = useMemo(
    () => (wantsData && !dataLoading ? dataResult.hits : []),
    [wantsData, dataLoading, dataResult],
  );
  const dataFailed = wantsData && !dataLoading && dataResult.failed;
  const chatLoading = isChatSearch && Boolean(chatSearchQ) && chatResult.q !== chatSearchQ;
  const chatHits = useMemo(
    () => (isChatSearch && !chatLoading ? chatResult.hits : []),
    [isChatSearch, chatLoading, chatResult],
  );

  // Recent items, read once per open (the palette remounts each time).
  const [recent] = useState<RecentItem[]>(() => loadRecent(username));

  const runCommand = useCallback(
    (cmd: Command) => {
      pushRecent(username, { kind: 'command', id: cmd.id });
      cmd.action();
    },
    [username],
  );
  const runHit = useCallback(
    (hit: SearchHit) => {
      pushRecent(username, { kind: 'hit', hit });
      onOpenHit(hit);
    },
    [username, onOpenHit],
  );

  const handleAiAction = useCallback(() => {
    if (!aiParsed.isAi) return;
    const question = aiParsed.question.trim();
    if (question) {
      setPendingAiQuery(question);
    }
    onNavigate('ai-chat');
    onClose();
  }, [aiParsed, onNavigate, onClose]);

  const items = useMemo((): PaletteItem[] => {
    const fromCommand = (cmd: Command, group: string = cmd.group): PaletteItem => ({
      key: `${group}:${cmd.id}`,
      group,
      primary: cmd.label,
      text: cmd.label,
      icon: cmd.icon,
      run: () => runCommand(cmd),
    });
    const fromHit = (hit: SearchHit, group: string = HIT_GROUP[hit.type]): PaletteItem => ({
      key: `${group}:${hit.type}:${hit.id ?? hit.vlan ?? hit.label}`,
      group,
      primary: hitPrimary(hit),
      secondary: hitSecondary(hit),
      text: [hit.label, hit.mac_address, hit.ip_address, hit.detail].filter(Boolean).join(', '),
      icon: HIT_ICON[hit.type],
      chip: hit.type === 'alert' && hit.severity ? hit.severity : undefined,
      run: () => runHit(hit),
    });

    if (aiParsed.isAi) {
      return [
        {
          key: 'ai:ask',
          group: 'AI',
          primary: `Ask AI: ${aiParsed.question || '...'}`,
          secondary: 'Press Enter to open AI Chat',
          text: `Ask AI: ${aiParsed.question}`,
          icon: <AskAIIcon fontSize="small" color="primary" />,
          run: handleAiAction,
        },
      ];
    }

    if (isChatSearch) {
      return chatHits.map((hit) => ({
        key: `chat:${hit.conversation_id}-${hit.message_id ?? 'title'}`,
        group: 'AI conversations',
        primary: hit.conversation_title ?? 'Untitled',
        secondary: hit.snippet,
        text: hit.conversation_title ?? 'Untitled',
        icon: <SearchIcon fontSize="small" />,
        chip: hit.matched_in,
        run: () => {
          // AI Chat has no deep link to one conversation yet: open the page.
          onNavigate('ai-chat');
          onClose();
        },
      }));
    }

    const q = query.trim().toLowerCase();
    if (!q) {
      const byId = new Map(commands.map((c) => [c.id, c]));
      const recentItems: PaletteItem[] = [];
      for (const r of recent) {
        if (r.kind === 'command') {
          const cmd = byId.get(r.id);
          if (cmd) recentItems.push(fromCommand(cmd, 'Recent'));
        } else if (can(HIT_PERMISSION[r.hit.type])) {
          recentItems.push(fromHit(r.hit, 'Recent'));
        }
      }
      return [...recentItems, ...commands.map((c) => fromCommand(c))];
    }

    const matching = commands.filter(
      (cmd) =>
        cmd.label.toLowerCase().includes(q) ||
        (cmd.keywords ?? []).some((k) => k.toLowerCase().includes(q)),
    );
    return [...matching.map((c) => fromCommand(c)), ...dataHits.map((h) => fromHit(h))];
  }, [
    aiParsed,
    isChatSearch,
    chatHits,
    query,
    commands,
    recent,
    dataHits,
    can,
    runCommand,
    runHit,
    handleAiAction,
    onNavigate,
    onClose,
  ]);

  // Keep the active option inside the list when results change.
  const active = items.length === 0 ? -1 : Math.min(activeIndex, items.length - 1);
  const optionId = (index: number) => `${baseId}-option-${index}`;

  useEffect(() => {
    if (active < 0) return;
    const el = listRef.current?.querySelector<HTMLElement>(`[id="${optionId(active)}"]`);
    el?.scrollIntoView?.({ block: 'nearest' });
    // optionId depends on baseId only, which is stable.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active]);

  const handleQueryChange = (next: string) => {
    setQuery(next);
    setActiveIndex(0);
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (items.length > 0) setActiveIndex((active + 1) % items.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (items.length > 0) setActiveIndex((active - 1 + items.length) % items.length);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (active >= 0) items[active].run();
    } else if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    }
  };

  // Group consecutive items under one heading, keeping the flat index.
  const groups: { name: string; entries: { item: PaletteItem; index: number }[] }[] = [];
  items.forEach((item, index) => {
    const last = groups[groups.length - 1];
    if (last && last.name === item.group) last.entries.push({ item, index });
    else groups.push({ name: item.group, entries: [{ item, index }] });
  });

  // Status line under the input (also read by screen readers).
  let status = '';
  if (aiParsed.isAi) status = 'Press Enter to ask AI';
  else if (isChatSearch && !chatSearchQ) status = 'Type after "search:" to search AI conversations';
  else if (isChatSearch && chatLoading) status = 'Searching conversations...';
  else if (isChatSearch && chatHits.length === 0) status = `No conversations matched "${chatSearchQ}"`;
  else if (dataLoading) status = 'Searching...';
  else if (dataFailed) status = 'Search is not available right now. Pages and actions still work.';
  else if (items.length === 0 && query.trim()) status = `No results for "${query.trim()}"`;
  const countText =
    items.length > 0 ? `${items.length} result${items.length === 1 ? '' : 's'}` : '';

  const placeholder = aiAllowed
    ? 'Search switches, devices, pages, actions... (? to ask AI)'
    : 'Search switches, devices, pages, actions...';

  return (
    <DialogContent sx={{ p: 0 }}>
      <Box sx={{ px: 2, pt: 2 }}>
        <TextField
          fullWidth
          autoFocus
          placeholder={placeholder}
          value={query}
          onChange={(e) => handleQueryChange(e.target.value)}
          onKeyDown={handleKeyDown}
          size="small"
          autoComplete="off"
          slotProps={{
            htmlInput: {
              'aria-label': 'Command palette search',
              role: 'combobox',
              'aria-expanded': items.length > 0,
              'aria-controls': listboxId,
              'aria-autocomplete': 'list',
              'aria-activedescendant': active >= 0 ? optionId(active) : undefined,
              maxLength: SEARCH_MAX_LENGTH + 20,
              spellCheck: false,
            },
          }}
        />
      </Box>
      <Box component="span" aria-live="polite" sx={visuallyHidden}>
        {status || countText}
      </Box>
      {status && (
        <Box sx={{ px: 2, pt: 1.5, display: 'flex', alignItems: 'center', gap: 1 }}>
          {(dataLoading || chatLoading) && <CircularProgress size={16} />}
          <Typography variant="body2" sx={{ color: 'text.secondary' }}>
            {status}
          </Typography>
        </Box>
      )}
      <List
        ref={listRef}
        component="div"
        id={listboxId}
        role="listbox"
        aria-label="Results"
        sx={{ overflowY: 'auto', maxHeight: '55vh', pb: 1 }}
      >
        {groups.map((group, gi) => {
          const headingId = `${baseId}-group-${gi}`;
          return (
            <Box key={`${group.name}-${gi}`} role="group" aria-labelledby={headingId}>
              <ListSubheader
                id={headingId}
                component="div"
                role="presentation"
                sx={{
                  lineHeight: '32px',
                  typography: 'overline',
                  color: 'text.secondary',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 0.75,
                }}
              >
                {group.name === 'Recent' && <RecentIcon sx={{ fontSize: 16 }} aria-hidden />}
                {group.name}
              </ListSubheader>
              {group.entries.map(({ item, index }) => (
                <ListItemButton
                  key={item.key}
                  id={optionId(index)}
                  component="div"
                  role="option"
                  aria-selected={index === active}
                  aria-label={item.text}
                  tabIndex={-1}
                  selected={index === active}
                  onClick={item.run}
                  onMouseMove={() => {
                    if (index !== active) setActiveIndex(index);
                  }}
                  // Keep the focus in the input when an option is clicked.
                  onMouseDown={(e: React.MouseEvent) => e.preventDefault()}
                >
                  {item.icon && <ListItemIcon sx={{ minWidth: 36 }}>{item.icon}</ListItemIcon>}
                  <ListItemText
                    primary={item.primary}
                    secondary={item.secondary}
                    slotProps={{ secondary: { noWrap: true, component: 'div' } }}
                  />
                  {item.chip && (
                    <Chip
                      label={item.chip}
                      size="small"
                      variant="outlined"
                      sx={{ height: 20, fontSize: 11, ml: 0.5 }}
                    />
                  )}
                </ListItemButton>
              ))}
            </Box>
          );
        })}
      </List>
      <Box
        sx={{
          px: 2,
          py: 1,
          borderTop: 1,
          borderColor: 'divider',
          display: { xs: 'none', sm: 'flex' },
          gap: 2,
          color: 'text.secondary',
          typography: 'caption',
        }}
        aria-hidden
      >
        <span>
          <kbd>Up</kbd> <kbd>Down</kbd> to move
        </span>
        <span>
          <kbd>Enter</kbd> to open
        </span>
        <span>
          <kbd>Esc</kbd> to close
        </span>
      </Box>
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
  username,
  onOpenSwitch,
  extensionContext,
  canRunTools = true,
}) => {
  const { can } = usePermissions();
  const [density, setDensity] = useDensity();
  const { commands: extensionCommands } = useExtensions();
  // Device opened from a search hit: its timeline drawer shows where it
  // was seen (switch, port, VLAN) over time.
  const [drawerDevice, setDrawerDevice] = useState<Device | null>(null);

  const navigate = useCallback(
    (page: string) => {
      onNavigate(page);
      onClose();
    },
    [onNavigate, onClose],
  );

  const openHit = useCallback(
    (hit: SearchHit) => {
      onClose();
      switch (hit.type) {
        case 'switch':
        case 'port': {
          const id = hit.type === 'switch' ? hit.id : hit.switch_id;
          if (id != null && onOpenSwitch) onOpenSwitch(id);
          else onNavigate('switches');
          break;
        }
        case 'vlan':
          // The topology map filters by VLAN from its hash (useTopologyFilters).
          window.location.hash = `#/topology?vlan=${encodeURIComponent(hit.vlan ?? '')}`;
          break;
        case 'alert':
          onNavigate('alerts');
          break;
        case 'device':
          if (hit.id == null) {
            onNavigate('devices');
            break;
          }
          deviceApi
            .getById(hit.id)
            .then((device) => setDrawerDevice(device))
            .catch(() => onNavigate('devices'));
          break;
      }
    },
    [onClose, onNavigate, onOpenSwitch],
  );

  const commands = useMemo((): Command[] => {
    const page = (
      id: string,
      label: string,
      icon: React.ReactNode,
      keywords: string[],
      extra: Partial<Command> = {},
    ): Command => ({
      id,
      label,
      group: 'Pages',
      icon,
      keywords,
      action: () => navigate(id),
      ...extra,
    });
    const setting = (
      id: string,
      label: string,
      icon: React.ReactNode,
      keywords: string[],
      extra: Partial<Command> = {},
    ): Command => page(id, label, icon, keywords, { group: 'Settings', ...extra });

    const fromExtensions: Command[] = extensionContext
      ? extensionCommands.map((cmd) => ({
          id: cmd.id,
          label: cmd.label,
          group: 'Actions' as const,
          icon: cmd.icon,
          keywords: cmd.keywords,
          adminOnly: cmd.adminOnly,
          action: () => {
            cmd.run(extensionContext);
            onClose();
          },
        }))
      : [];

    const actions: Command[] = [
      {
        id: 'run-scan',
        label: 'Run scan now',
        group: 'Actions',
        icon: <ScanIcon fontSize="small" />,
        keywords: ['scan', 'discover', 'probe'],
        requires: 'scan:trigger',
        action: () => {
          onTriggerScan();
          onClose();
        },
      },
      {
        id: 'add-switch',
        label: 'Add switch',
        group: 'Actions',
        icon: <AddIcon fontSize="small" />,
        keywords: ['new switch', 'create', 'inventory', 'register'],
        requires: 'switches:write',
        action: () => {
          requestAddSwitch();
          navigate('switches');
        },
      },
      ...(onToggleTheme
        ? [
            {
              id: 'toggle-theme',
              label: 'Toggle theme',
              group: 'Actions',
              icon: <ThemeIcon fontSize="small" />,
              keywords: ['dark mode', 'light mode', 'theme', 'appearance'],
              action: () => {
                onToggleTheme();
                onClose();
              },
            } satisfies Command,
          ]
        : []),
      density === 'compact'
        ? {
            id: 'density-comfortable',
            label: 'Use comfortable density',
            group: 'Actions',
            icon: <ComfortableIcon fontSize="small" />,
            keywords: ['density', 'spacing', 'rows', 'appearance', 'table'],
            action: () => {
              setDensity('comfortable');
              onClose();
            },
          }
        : {
            id: 'density-compact',
            label: 'Use compact density',
            group: 'Actions',
            icon: <CompactIcon fontSize="small" />,
            keywords: ['density', 'spacing', 'rows', 'appearance', 'table'],
            action: () => {
              setDensity('compact');
              onClose();
            },
          },
      {
        id: 'logout',
        label: 'Logout',
        group: 'Actions',
        icon: <LogoutIcon fontSize="small" />,
        keywords: ['sign out', 'exit', 'log off'],
        action: () => {
          onLogout();
          onClose();
        },
      },
    ];

    const pages: Command[] = [
      page('dashboard', 'Dashboard', <DashboardIcon fontSize="small" />, ['home', 'overview', 'stats']),
      page('statistics', 'Statistics', <StatisticsIcon fontSize="small" />, ['charts', 'graphs', 'analytics']),
      page('devices', 'Devices', <DevicesIcon fontSize="small" />, ['hosts', 'computers', 'endpoints', 'mac']),
      page('switches', 'Switches', <SwitchesIcon fontSize="small" />, ['router', 'network', 'equipment']),
      page('neighbors', 'Neighbors', <NeighborsIcon fontSize="small" />, ['lldp', 'cdp', 'adjacency']),
      page('topology', 'Topology', <TopologyIcon fontSize="small" />, ['map', 'graph', 'network view', 'vlan']),
      page('alerts', 'Alerts', <AlertsIcon fontSize="small" />, ['notifications', 'warnings', 'events']),
      page('tools', 'Tools', <ToolsIcon fontSize="small" />, ['ping', 'traceroute', 'diagnostic']),
      page('dhcp', 'DHCP', <DhcpIcon fontSize="small" />, ['ip leases', 'dhcp leases']),
      page('ai-chat', 'AI Chat', <AIChatIcon fontSize="small" />, ['ai', 'chat', 'assistant', 'llm'], {
        requires: 'ai:query',
      }),
      page('help', 'Help', <HelpIcon fontSize="small" />, ['docs', 'documentation', 'support']),
      page('legal', 'Legal Documents', <LegalIcon fontSize="small" />, ['terms', 'privacy', 'policy', 'tos']),
      page('admin', 'Admin', <AdminIcon fontSize="small" />, ['users', 'roles', 'administration'], {
        adminOnly: true,
      }),
      page('retired-assets', 'Retired Assets', <RetiredIcon fontSize="small" />, ['retired', 'archive'], {
        adminOnly: true,
      }),
      page('anomaly-results', 'Anomaly Results', <AnomalyIcon fontSize="small" />, ['anomaly', 'outlier'], {
        adminOnly: true,
      }),
    ];

    const settings: Command[] = [
      setting('settings', 'Settings', <SettingsIcon fontSize="small" />, ['config', 'preferences', 'general']),
      setting('schedules', 'Scan schedules', <SchedulesIcon fontSize="small" />, ['schedule', 'cron', 'scan']),
      setting('alerting-settings', 'Alerting settings', <AlertsIcon fontSize="small" />, [
        'alert rules',
        'notifications',
        'channels',
        'email',
        'webhook',
      ]),
      setting('telemetry-settings', 'Privacy and telemetry', <PrivacyIcon fontSize="small" />, [
        'privacy',
        'telemetry',
        'usage',
      ]),
      setting('two-factor', 'Two-factor authentication', <SecurityIcon fontSize="small" />, [
        'security',
        '2fa',
        'totp',
        'mfa',
      ]),
      setting('ai-settings', 'AI settings', <AISettingsIcon fontSize="small" />, ['ai', 'provider', 'model'], {
        requires: 'ai:query',
      }),
      setting('dhcp-sources', 'DHCP sources', <DhcpSourcesIcon fontSize="small" />, ['dhcp', 'kea', 'leases'], {
        adminOnly: true,
      }),
      setting('log-settings', 'Log settings', <LogsIcon fontSize="small" />, ['logs', 'logging', 'syslog'], {
        adminOnly: true,
      }),
    ];

    return [...actions, ...fromExtensions, ...pages, ...settings]
      .filter((cmd) => !cmd.adminOnly || userRole === 'admin')
      .filter((cmd) => canRunTools || cmd.id !== 'tools')
      .filter((cmd) => !cmd.requires || can(cmd.requires));
  }, [
    navigate,
    onTriggerScan,
    onToggleTheme,
    onLogout,
    onClose,
    userRole,
    extensionContext,
    extensionCommands,
    canRunTools,
    can,
    density,
    setDensity,
  ]);

  return (
    <>
      <Dialog
        open={open}
        onClose={onClose}
        maxWidth="sm"
        fullWidth
        aria-label="Command palette"
        slotProps={{
          paper: {
            sx: {
              position: 'fixed',
              top: '10vh',
              // xs: full width with a small margin so the palette is usable
              // at 360px. sm+: centred at maxWidth="sm".
              m: { xs: 1, sm: 0 },
              maxHeight: '75vh',
              width: { xs: 'calc(100% - 16px)', sm: undefined },
            },
          },
        }}
      >
        <CommandPaletteInner
          commands={commands}
          onClose={onClose}
          onNavigate={onNavigate}
          onOpenHit={openHit}
          username={username}
        />
      </Dialog>
      {drawerDevice != null && (
        <Suspense fallback={null}>
          <DeviceTimelineDrawer device={drawerDevice} open onClose={() => setDrawerDevice(null)} />
        </Suspense>
      )}
    </>
  );
};
