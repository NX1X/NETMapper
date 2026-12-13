// SearchFilterBar - text search + VLAN multi-select chip input for the Topology page.
//
// Props:
//   query      - current text search string
//   vlans      - currently active VLAN filters (string array)
//   allVlans   - all VLAN IDs seen on attached devices (for the autocomplete list)
//   onChange   - called whenever query or vlans change
//   onClear    - called when the user clicks "Clear filters"

import React, { useCallback, useState } from 'react';
import {
  Box,
  Button,
  Chip,
  IconButton,
  InputAdornment,
  MenuItem,
  Select,
  TextField,
  Tooltip,
  Typography,
  type SelectChangeEvent,
} from '@mui/material';
import {
  Clear as ClearIcon,
  FilterList as FilterListIcon,
  Search as SearchIcon,
} from '@mui/icons-material';

export interface SearchFilterBarProps {
  query: string;
  vlans: string[];
  allVlans: string[];
  onChange: (query: string, vlans: string[]) => void;
  onClear: () => void;
}

export const SearchFilterBar: React.FC<SearchFilterBarProps> = ({
  query,
  vlans,
  allVlans,
  onChange,
  onClear,
}) => {
  const [localQuery, setLocalQuery] = useState(query);

  // Commit the local query to the parent on Enter or blur.
  const commitQuery = useCallback(
    (value: string) => {
      onChange(value, vlans);
    },
    [vlans, onChange]
  );

  const handleQueryChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const v = e.target.value;
    setLocalQuery(v);
    // Live filter: push every keystroke so the graph highlights immediately.
    onChange(v, vlans);
  };

  const handleVlanChange = (e: SelectChangeEvent<string[]>) => {
    const selected = typeof e.target.value === 'string'
      ? e.target.value.split(',')
      : e.target.value;
    onChange(localQuery, selected);
  };

  const handleClearQuery = () => {
    setLocalQuery('');
    onChange('', vlans);
  };

  const handleClear = () => {
    setLocalQuery('');
    onClear();
  };

  const hasActiveFilters = query.length > 0 || vlans.length > 0;

  return (
    <Box
      data-testid="search-filter-bar"
      sx={{
        display: 'flex',
        alignItems: { xs: 'stretch', sm: 'center' },
        flexDirection: { xs: 'column', sm: 'row' },
        gap: 1.5,
        flexWrap: 'wrap',
        mb: 1.5,
      }}
    >
      {/* Text search */}
      <TextField
        size="small"
        placeholder="Search by MAC / IP / hostname / port"
        value={localQuery}
        onChange={handleQueryChange}
        onBlur={() => commitQuery(localQuery)}
        onKeyDown={(e) => {
          if (e.key === 'Enter') commitQuery(localQuery);
        }}
        sx={{ minWidth: { xs: 0, sm: 280 }, width: { xs: '100%', sm: 'auto' } }}
        slotProps={{
          input: {
            startAdornment: (
              <InputAdornment position="start">
                <SearchIcon fontSize="small" />
              </InputAdornment>
            ),
            endAdornment: localQuery ? (
              <InputAdornment position="end">
                <IconButton
                  size="small"
                  aria-label="clear search"
                  onClick={handleClearQuery}
                >
                  <ClearIcon fontSize="small" />
                </IconButton>
              </InputAdornment>
            ) : null,
          },

          htmlInput: { 'aria-label': 'search topology' }
        }} />
      {/* VLAN multi-select */}
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
        <FilterListIcon fontSize="small" color="action" />
        <Typography variant="body2" noWrap sx={{
          color: "text.secondary"
        }}>
          VLAN:
        </Typography>
        <Select
          multiple
          displayEmpty
          size="small"
          value={vlans}
          onChange={handleVlanChange}
          renderValue={(selected) => {
            if ((selected as string[]).length === 0) {
              return (
                <Typography variant="body2" sx={{
                  color: "text.secondary"
                }}>All</Typography>
              );
            }
            return (
              <Box sx={{ display: 'flex', gap: 0.5, flexWrap: 'wrap' }}>
                {(selected as string[]).map((v) => (
                  <Chip key={v} label={`VLAN ${v}`} size="small" />
                ))}
              </Box>
            );
          }}
          sx={{ minWidth: 140 }}
          inputProps={{ 'aria-label': 'filter by VLAN' }}
        >
          {allVlans.length === 0 ? (
            <MenuItem disabled value="">
              <em>No VLANs detected</em>
            </MenuItem>
          ) : (
            allVlans.map((v) => (
              <MenuItem key={v} value={v}>
                VLAN {v}
              </MenuItem>
            ))
          )}
        </Select>
      </Box>
      {/* Clear all filters */}
      <Tooltip title="Clear all filters">
        <span>
          <Button
            size="small"
            variant="outlined"
            onClick={handleClear}
            disabled={!hasActiveFilters}
            startIcon={<ClearIcon />}
            aria-label="clear filters"
          >
            Clear
          </Button>
        </span>
      </Tooltip>
    </Box>
  );
};
