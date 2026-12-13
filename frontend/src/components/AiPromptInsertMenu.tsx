// AiPromptInsertMenu
//
// Dropdown menu that lists AI prompt templates. Selecting one calls
// onInsert(body) so the caller (AIChat input area) can append the template
// text to the message field.
//
// Templates are loaded on mount via GET /ai/prompt-templates.
//
// Security: no dangerouslySetInnerHTML, no eval, no localStorage.

import React, { useCallback, useEffect, useState } from 'react';
import {
  Button,
  CircularProgress,
  Divider,
  ListItemText,
  Menu,
  MenuItem,
  Tooltip,
  Typography,
} from '@mui/material';
import { ExpandMore as ChevronIcon } from '@mui/icons-material';
import { aiPromptTemplateApi } from '../services/api';
import type { AiPromptTemplate } from '../types';

export interface AiPromptInsertMenuProps {
  onInsert: (body: string) => void;
}

export const AiPromptInsertMenu: React.FC<AiPromptInsertMenuProps> = ({
  onInsert,
}) => {
  const [templates, setTemplates] = useState<AiPromptTemplate[]>([]);
  const [loading, setLoading] = useState(true);
  const [anchorEl, setAnchorEl] = useState<null | HTMLElement>(null);
  const open = Boolean(anchorEl);

  useEffect(() => {
    aiPromptTemplateApi
      .list()
      .then(setTemplates)
      .catch(() => setTemplates([]))
      .finally(() => setLoading(false));
  }, []);

  const handleOpen = useCallback((e: React.MouseEvent<HTMLButtonElement>) => {
    setAnchorEl(e.currentTarget);
  }, []);

  const handleClose = useCallback(() => {
    setAnchorEl(null);
  }, []);

  const handleSelect = useCallback(
    (body: string) => {
      onInsert(body);
      handleClose();
    },
    [onInsert, handleClose],
  );

  return (
    <>
      <Tooltip title="Insert a prompt template">
        <Button
          size="small"
          variant="outlined"
          endIcon={loading ? <CircularProgress size={14} /> : <ChevronIcon />}
          onClick={handleOpen}
          disabled={loading}
          aria-label="Templates"
          aria-haspopup="true"
          aria-expanded={open ? 'true' : undefined}
          aria-controls={open ? 'prompt-insert-menu' : undefined}
          sx={{ minWidth: 100, whiteSpace: 'nowrap' }}
        >
          Templates
        </Button>
      </Tooltip>
      <Menu
        id="prompt-insert-menu"
        anchorEl={anchorEl}
        open={open}
        onClose={handleClose}
        anchorOrigin={{ vertical: 'top', horizontal: 'left' }}
        transformOrigin={{ vertical: 'bottom', horizontal: 'left' }}
        slotProps={{
          paper: { sx: { minWidth: 220, maxHeight: 360 } },
        }}
      >
        {templates.length === 0 ? (
          <MenuItem
            onClick={() => {
              handleClose();
              window.location.hash = '#/ai-settings';
            }}
            aria-label="Open AI Settings to create a prompt template"
          >
            <ListItemText
              primary={
                <Typography variant="body2" sx={{
                  color: "text.secondary"
                }}>
                  No templates yet. Create one in AI Settings &rarr;
                </Typography>
              }
            />
          </MenuItem>
        ) : (
          templates.map((tpl, idx) => [
            idx > 0 && tpl.user_id !== templates[idx - 1]?.user_id ? (
              <Divider key={`divider-${tpl.id}`} />
            ) : null,
            <MenuItem
              key={tpl.id}
              onClick={() => handleSelect(tpl.body)}
              aria-label={`Insert template: ${tpl.name}`}
            >
              <ListItemText
                primary={tpl.name}
                secondary={tpl.user_id === null ? 'Organisation' : undefined}
                slotProps={{
                  primary: { noWrap: true }
                }}
              />
            </MenuItem>,
          ])
        )}
      </Menu>
    </>
  );
};
