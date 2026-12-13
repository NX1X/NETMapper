// AIChatSearchInput - debounced search over AI Chat conversations.
// Renders a controlled text field + an absolutely-positioned results dropdown.
// No localStorage. No innerHTML/eval. Debounce avoids hammering the API.

import React, {
  useCallback,
  useEffect,
  useRef,
  useState,
} from 'react';
import {
  Box,
  Chip,
  CircularProgress,
  IconButton,
  InputAdornment,
  Paper,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  Clear as ClearIcon,
  Search as SearchIcon,
} from '@mui/icons-material';
import { RelativeDate } from './RelativeDate';
import type { AISearchHit } from '../types';

export interface AIChatSearchInputProps {
  /** Controlled input value. */
  value: string;
  /** Called on every keystroke - update external state. */
  onChange: (v: string) => void;
  /** Called (debounced 300 ms) with the current query string. */
  onSearch: (q: string) => void;
  /** Search hit rows to display in the dropdown. */
  hits: AISearchHit[];
  /** True while the search API call is in-flight. */
  loading?: boolean;
  /** Called when the user clicks a result row. */
  onSelect: (conversationId: number, messageId?: number) => void;
}

const DEBOUNCE_MS = 300;

export const AIChatSearchInput: React.FC<AIChatSearchInputProps> = ({
  value,
  onChange,
  onSearch,
  hits,
  loading,
  onSelect,
}) => {
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);

  // Debounce: fire onSearch 300 ms after the user stops typing.
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const handleChange = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      const v = e.target.value;
      onChange(v);
      if (timerRef.current) clearTimeout(timerRef.current);
      timerRef.current = setTimeout(() => {
        onSearch(v);
      }, DEBOUNCE_MS);
      setOpen(v.trim().length > 0);
    },
    [onChange, onSearch],
  );

  const handleClear = useCallback(() => {
    onChange('');
    onSearch('');
    setOpen(false);
  }, [onChange, onSearch]);

  const handleSelect = useCallback(
    (hit: AISearchHit) => {
      setOpen(false);
      onChange('');
      onSearch('');
      onSelect(hit.conversation_id, hit.message_id ?? undefined);
    },
    [onChange, onSearch, onSelect],
  );

  // When value is empty, ensure dropdown is closed.
  // Compute this as a guard rather than via effect to avoid set-state-in-effect lint error.
  const showDropdown = open && value.trim().length > 0;

  // Cleanup debounce timer on unmount.
  useEffect(() => {
    return () => {
      if (timerRef.current) clearTimeout(timerRef.current);
    };
  }, []);

  // Close on click outside via document mousedown listener.
  useEffect(() => {
    const handleDocClick = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', handleDocClick);
    return () => document.removeEventListener('mousedown', handleDocClick);
  }, []);

  return (
    <Box ref={containerRef} sx={{ position: 'relative' }}>
      <TextField
        fullWidth
        size="small"
        placeholder="Search conversations..."
        value={value}
        onChange={handleChange}
        onFocus={() => {
          if (value.trim().length > 0 && hits.length > 0) setOpen(true);
        }}
        slotProps={{
          input: {
            startAdornment: (
              <InputAdornment position="start">
                {loading ? (
                  <CircularProgress size={16} role="progressbar" aria-label="search-loading" />
                ) : (
                  <SearchIcon fontSize="small" color="action" />
                )}
              </InputAdornment>
            ),
            endAdornment: value ? (
              <InputAdornment position="end">
                <Tooltip title="Clear search">
                  <IconButton
                    size="small"
                    onClick={handleClear}
                    aria-label="Clear search"
                    edge="end"
                  >
                    <ClearIcon fontSize="small" />
                  </IconButton>
                </Tooltip>
              </InputAdornment>
            ) : null,
          },

          htmlInput: { 'aria-label': 'Search AI conversations' }
        }} />
      {showDropdown && (
        <Paper
          elevation={4}
          data-testid="ai-search-dropdown"
          sx={{
            position: 'absolute',
            top: '100%',
            left: 0,
            right: 0,
            zIndex: 1300,
            mt: 0.5,
            maxHeight: 320,
            overflowY: 'auto',
          }}
          aria-label="Search results"
        >
          {hits.length === 0 && !loading && (
            <Box sx={{ px: 2, py: 1.5 }}>
              <Typography variant="body2" sx={{
                color: "text.secondary"
              }}>
                No results for &quot;{value}&quot;
              </Typography>
            </Box>
          )}
          {hits.map((hit, idx) => (
            <Box
              key={`${hit.conversation_id}-${hit.message_id ?? idx}`}
              onClick={() => handleSelect(hit)}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') handleSelect(hit);
              }}
              aria-label={`Go to conversation: ${hit.conversation_title ?? 'Untitled'}`}
              sx={{
                px: 2,
                py: 1,
                cursor: 'pointer',
                borderBottom: 1,
                borderColor: 'divider',
                '&:hover': { bgcolor: 'action.hover' },
                '&:last-child': { borderBottom: 0 },
              }}
            >
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, mb: 0.25 }}>
                <Typography variant="body2" noWrap sx={{ fontWeight: 600, flexGrow: 1 }}>
                  {hit.conversation_title ?? 'Untitled'}
                </Typography>
                <Chip
                  label={hit.matched_in === 'title' ? 'title' : 'message'}
                  size="small"
                  color={hit.matched_in === 'title' ? 'primary' : 'default'}
                  variant="outlined"
                  sx={{ height: 18, fontSize: 10, flexShrink: 0 }}
                />
              </Box>
              <Typography
                variant="caption"
                sx={{
                  color: "text.secondary",
                  display: '-webkit-box',
                  WebkitLineClamp: 2,
                  WebkitBoxOrient: 'vertical',
                  overflow: 'hidden',
                  wordBreak: 'break-word'
                }}>
                {hit.snippet}
              </Typography>
              {hit.occurred_at && (
                <Typography
                  variant="caption"
                  sx={{
                    color: "text.disabled",
                    display: 'block',
                    mt: 0.25
                  }}>
                  <RelativeDate value={hit.occurred_at} />
                </Typography>
              )}
            </Box>
          ))}
        </Paper>
      )}
    </Box>
  );
};
