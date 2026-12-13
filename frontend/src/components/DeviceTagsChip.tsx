// DeviceTagsChip - inline-edit tag chips per device.
//
// Tags are persisted to the server via PUT /me/preferences/device_tags, which
// stores a JSON object mapping device IDs (string keys) to string arrays.
// The usePreference hook handles seamless one-time migration from the legacy
// per-device localStorage keys (netmapper.device_tags.<device_id>).
//
// Props:
//   deviceId   - the Device.id (used as the map key)
//   maxVisible - max chips before "+N more" tooltip (default 3)
//   compact    - use xs-size chips (suitable for DataGrid cells)

import React, { useState, useCallback } from 'react';
import {
  Box,
  Chip,
  ClickAwayListener,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import { Add as AddIcon } from '@mui/icons-material';
import { usePreference } from '../hooks/usePreference';

type TagMap = Record<string, string[]>;

const EMPTY_TAG_MAP: TagMap = {};

interface DeviceTagsChipProps {
  deviceId: number;
  maxVisible?: number;
  compact?: boolean;
}

export const DeviceTagsChip: React.FC<DeviceTagsChipProps> = ({
  deviceId,
  maxVisible = 3,
  compact = false,
}) => {
  const { value: tagMap, setValue: setTagMap } = usePreference<TagMap>(
    'device_tags',
    EMPTY_TAG_MAP,
  );
  const [adding, setAdding] = useState(false);
  const [inputValue, setInputValue] = useState('');

  const key = String(deviceId);
  const tags: string[] = tagMap[key] ?? [];

  const persistAndSet = useCallback(
    (next: string[]) => {
      void setTagMap({ ...tagMap, [key]: next });
    },
    [tagMap, key, setTagMap],
  );

  const handleDelete = (tag: string) => {
    persistAndSet(tags.filter((t) => t !== tag));
  };

  const handleAddConfirm = () => {
    const trimmed = inputValue.trim();
    if (trimmed && !tags.includes(trimmed)) {
      persistAndSet([...tags, trimmed]);
    }
    setInputValue('');
    setAdding(false);
  };

  const handleInputKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      handleAddConfirm();
    }
    if (e.key === 'Escape') {
      setInputValue('');
      setAdding(false);
    }
  };

  const chipSize = compact ? 'small' : 'small';
  const visible = tags.slice(0, maxVisible);
  const overflow = tags.length - maxVisible;

  return (
    <ClickAwayListener
      onClickAway={() => {
        if (adding) {
          handleAddConfirm();
        }
      }}
    >
      <Box
        sx={{
          display: "flex",
          alignItems: "center",
          flexWrap: "wrap",
          gap: 0.5
        }}>
        {visible.map((tag) => (
          <Chip
            key={tag}
            label={tag}
            size={chipSize}
            onDelete={() => handleDelete(tag)}
            sx={{ maxWidth: 120 }}
          />
        ))}

        {overflow > 0 && (
          <Tooltip
            title={
              <Box>
                {tags.slice(maxVisible).map((t) => (
                  <Typography key={t} variant="caption" sx={{
                    display: "block"
                  }}>
                    {t}
                  </Typography>
                ))}
              </Box>
            }
          >
            <Chip
              label={`+${overflow} more`}
              size={chipSize}
              variant="outlined"
              sx={{ cursor: 'default' }}
            />
          </Tooltip>
        )}

        {adding ? (
          <TextField
            value={inputValue}
            onChange={(e) => setInputValue(e.target.value)}
            onKeyDown={handleInputKeyDown}
            onBlur={handleAddConfirm}
            size="small"
            autoFocus
            placeholder="Tag name"
            variant="outlined"
            sx={{ width: 100, '& .MuiOutlinedInput-input': { py: 0.25, px: 0.75, fontSize: '0.75rem' } }}
            slotProps={{
              htmlInput: { maxLength: 32 }
            }}
          />
        ) : (
          <Tooltip title="Add tag">
            <Chip
              label={<AddIcon sx={{ fontSize: 14 }} />}
              size={chipSize}
              variant="outlined"
              onClick={() => setAdding(true)}
              aria-label="Add tag"
              sx={{ cursor: 'pointer', px: 0 }}
            />
          </Tooltip>
        )}
      </Box>
    </ClickAwayListener>
  );
};
