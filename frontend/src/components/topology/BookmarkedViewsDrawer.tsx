// BookmarkedViewsDrawer - save and restore named topology views.
//
// Bookmarks are persisted to the server via the user view
// preferences endpoint (PUT /me/preferences/topology_bookmarks).  On first
// load after the migration, any existing localStorage value under
// netmapper.topology.bookmarks.<userId> is ignored in favour of the
// server-side value; the usePreference hook performs a one-time seamless
// migration from the legacy netmapper.topology.bookmarks key when no server
// row exists yet.
//
// Each bookmark captures:
//   name    - user-supplied display name
//   filters - { query, vlans } at the time of saving
//   zoom    - current zoom level (from react-flow state)
//   pan     - { x, y } viewport position (from react-flow state)

import React, { useCallback, useState } from 'react';
import {
  Box,
  Divider,
  Drawer,
  IconButton,
  List,
  ListItem,
  ListItemText,
  Skeleton,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  Bookmark as BookmarkIcon,
  BookmarkAdd as BookmarkAddIcon,
  Close as CloseIcon,
  Delete as DeleteIcon,
  RestoreFromTrash as LoadIcon,
} from '@mui/icons-material';
import type { TopologyFilters } from '../../hooks/useTopologyFilters';
import { usePreference } from '../../hooks/usePreference';

export interface BookmarkEntry {
  id: string;
  name: string;
  filters: TopologyFilters;
  zoom: number;
  pan: { x: number; y: number };
  savedAt: string; // ISO timestamp
}

interface BookmarkedViewsDrawerProps {
  open: boolean;
  onClose: () => void;
  /** No longer used for storage scoping - kept for API compatibility. */
  userId?: string;
  currentFilters: TopologyFilters;
  currentZoom: number;
  currentPan: { x: number; y: number };
  onLoad: (bookmark: BookmarkEntry) => void;
}

const EMPTY_BOOKMARKS: BookmarkEntry[] = [];

export const BookmarkedViewsDrawer: React.FC<BookmarkedViewsDrawerProps> = ({
  open,
  onClose,
  currentFilters,
  currentZoom,
  currentPan,
  onLoad,
}) => {
  const { value: bookmarks, setValue: setBookmarks, loading } = usePreference<BookmarkEntry[]>(
    'topology_bookmarks',
    EMPTY_BOOKMARKS,
  );
  const [newName, setNewName] = useState('');

  const handleSave = useCallback(() => {
    const name = newName.trim() || `View ${new Date().toLocaleTimeString()}`;
    const entry: BookmarkEntry = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      name,
      filters: { ...currentFilters, vlans: [...currentFilters.vlans] },
      zoom: currentZoom,
      pan: { ...currentPan },
      savedAt: new Date().toISOString(),
    };
    void setBookmarks([...bookmarks, entry]);
    setNewName('');
  }, [newName, bookmarks, currentFilters, currentZoom, currentPan, setBookmarks]);

  const handleDelete = useCallback(
    (id: string) => {
      void setBookmarks(bookmarks.filter((b) => b.id !== id));
    },
    [bookmarks, setBookmarks],
  );

  const handleLoad = useCallback(
    (b: BookmarkEntry) => {
      onLoad(b);
      onClose();
    },
    [onLoad, onClose],
  );

  return (
    <Drawer
      anchor="right"
      open={open}
      onClose={onClose}
      slotProps={{
        paper: { sx: { width: 340, p: 2 } }
      }}
    >
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <BookmarkIcon />
          <Typography variant="h6">Bookmarked Views</Typography>
        </Box>
        <IconButton onClick={onClose} size="small" aria-label="close bookmarks">
          <CloseIcon />
        </IconButton>
      </Box>
      <Divider sx={{ mb: 2 }} />
      {/* Save current view */}
      <Box sx={{ mb: 2 }}>
        <Typography variant="subtitle2" gutterBottom>
          Save current view
        </Typography>
        <Box sx={{ display: 'flex', gap: 1 }}>
          <TextField
            size="small"
            placeholder="View name (optional)"
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter') handleSave(); }}
            fullWidth
            slotProps={{
              htmlInput: { 'aria-label': 'bookmark name' }
            }}
          />
          <Tooltip title="Save current view">
            <IconButton
              size="small"
              color="primary"
              onClick={handleSave}
              aria-label="save bookmark"
              sx={{ flexShrink: 0 }}
            >
              <BookmarkAddIcon />
            </IconButton>
          </Tooltip>
        </Box>
        {/* Show what will be saved */}
        <Typography
          variant="caption"
          sx={{
            color: "text.secondary",
            mt: 0.5,
            display: 'block'
          }}>
          Saves: query=&quot;{currentFilters.query}&quot;
          {currentFilters.vlans.length > 0 && `, VLANs: ${currentFilters.vlans.join(', ')}`}
        </Typography>
      </Box>
      <Divider sx={{ mb: 1.5 }} />
      {/* List of saved bookmarks */}
      {loading ? (
        <Box>
          <Skeleton variant="rectangular" height={48} sx={{ mb: 1, borderRadius: 1 }} />
          <Skeleton variant="rectangular" height={48} sx={{ borderRadius: 1 }} />
        </Box>
      ) : bookmarks.length === 0 ? (
        <Typography
          variant="body2"
          sx={{
            color: "text.secondary",
            textAlign: 'center',
            mt: 2
          }}>
          No saved views yet. Use the save field above to bookmark your current view.
        </Typography>
      ) : (
        <List dense disablePadding>
          {bookmarks.map((b) => (
            <ListItem
              key={b.id}
              disablePadding
              sx={{
                mb: 1,
                border: '1px solid',
                borderColor: 'divider',
                borderRadius: 1,
                px: 1,
                py: 0.5,
              }}
              secondaryAction={
                <Box sx={{ display: 'flex', gap: 0.5 }}>
                  <Tooltip title="Load this view">
                    <IconButton
                      edge="end"
                      size="small"
                      onClick={() => handleLoad(b)}
                      aria-label={`load bookmark ${b.name}`}
                    >
                      <LoadIcon fontSize="small" />
                    </IconButton>
                  </Tooltip>
                  <Tooltip title="Delete">
                    <IconButton
                      edge="end"
                      size="small"
                      onClick={() => handleDelete(b.id)}
                      aria-label={`delete bookmark ${b.name}`}
                    >
                      <DeleteIcon fontSize="small" />
                    </IconButton>
                  </Tooltip>
                </Box>
              }
            >
              <ListItemText
                primary={b.name}
                secondary={
                  <>
                    {b.filters.query && <span>q: {b.filters.query}</span>}
                    {b.filters.vlans.length > 0 && (
                      <span> | VLANs: {b.filters.vlans.join(', ')}</span>
                    )}
                    <span> | {new Date(b.savedAt).toLocaleDateString()}</span>
                  </>
                }
                slotProps={{
                  primary: { variant: 'body2', sx: { fontWeight: 600 } },
                  secondary: { variant: 'caption' }
                }} />
            </ListItem>
          ))}
        </List>
      )}
    </Drawer>
  );
};
