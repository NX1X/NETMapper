// ScanDiffPicker - two-scan selector for the scan diff view.
//
// Props:
//   value    - { aId: number | null, bId: number | null }
//   onChange - called whenever either Select changes; callers trigger the diff.
//   scans    - ScanProgress[] fetched from /scan-history by the parent.
//
// The "Swap" button swaps A and B ids so the operator can quickly reverse the
// comparison direction without clearing the selects.
//
// Scan labels show: "Scan #<id> - <started_at date/time> (<status>)".

import React from 'react';
import {
  Box,
  Button,
  FormControl,
  InputLabel,
  MenuItem,
  Select,
  type SelectChangeEvent,
  Typography,
} from '@mui/material';
import SwapHorizIcon from '@mui/icons-material/SwapHoriz';
import type { ScanProgress } from '../types';

export interface ScanPickerValue {
  aId: number | null;
  bId: number | null;
}

interface ScanDiffPickerProps {
  value: ScanPickerValue;
  onChange: (next: ScanPickerValue) => void;
  scans: ScanProgress[];
}

function formatScanLabel(scan: ScanProgress): string {
  const ts = new Date(scan.started_at).toLocaleString();
  return `Scan #${scan.scan_id} - ${ts} (${scan.status})`;
}

export const ScanDiffPicker: React.FC<ScanDiffPickerProps> = ({
  value,
  onChange,
  scans,
}) => {
  const handleChangeA = (e: SelectChangeEvent<string>) => {
    const id = e.target.value === '' ? null : Number(e.target.value);
    onChange({ ...value, aId: id });
  };

  const handleChangeB = (e: SelectChangeEvent<string>) => {
    const id = e.target.value === '' ? null : Number(e.target.value);
    onChange({ ...value, bId: id });
  };

  const handleSwap = () => {
    onChange({ aId: value.bId, bId: value.aId });
  };

  return (
    <Box
      data-testid="scan-diff-picker"
      sx={{
        display: 'flex',
        alignItems: 'center',
        gap: 2,
        flexWrap: 'wrap',
        mb: 2,
      }}
    >
      <Typography
        variant="body2"
        sx={{
          color: "text.secondary",
          mr: 0.5
        }}>
        Compare:
      </Typography>
      <FormControl size="small" sx={{ minWidth: 280 }}>
        <InputLabel id="scan-a-label">Scan A (older)</InputLabel>
        <Select<string>
          labelId="scan-a-label"
          label="Scan A (older)"
          value={value.aId !== null ? String(value.aId) : ''}
          onChange={handleChangeA}
          inputProps={{ 'aria-label': 'Select scan A' }}
        >
          <MenuItem value="">
            <em>None</em>
          </MenuItem>
          {scans.map((s) => (
            <MenuItem key={s.scan_id} value={String(s.scan_id)}>
              {formatScanLabel(s)}
            </MenuItem>
          ))}
        </Select>
      </FormControl>
      <Button
        variant="outlined"
        size="small"
        onClick={handleSwap}
        startIcon={<SwapHorizIcon />}
        aria-label="Swap scan A and B"
        data-testid="swap-button"
      >
        Swap
      </Button>
      <FormControl size="small" sx={{ minWidth: 280 }}>
        <InputLabel id="scan-b-label">Scan B (newer)</InputLabel>
        <Select<string>
          labelId="scan-b-label"
          label="Scan B (newer)"
          value={value.bId !== null ? String(value.bId) : ''}
          onChange={handleChangeB}
          inputProps={{ 'aria-label': 'Select scan B' }}
        >
          <MenuItem value="">
            <em>None</em>
          </MenuItem>
          {scans.map((s) => (
            <MenuItem key={s.scan_id} value={String(s.scan_id)}>
              {formatScanLabel(s)}
            </MenuItem>
          ))}
        </Select>
      </FormControl>
    </Box>
  );
};
