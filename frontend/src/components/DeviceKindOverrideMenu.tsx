// DeviceKindOverrideMenu - small MUI Menu that lets an operator set or
// clear a device's device_kind via PATCH /devices/{id}/kind.

import React, { useState } from 'react';
import {
  Menu,
  MenuItem,
  ListItemText,
  ListItemIcon,
  Divider,
  CircularProgress,
} from '@mui/material';
import { Block as ClearIcon } from '@mui/icons-material';
import type { Device, DeviceKind } from '../types';
import { deviceKindApi, ApiError } from '../services/api';
import { useToast } from '../hooks/useToast';

const KIND_OPTIONS: Array<{ value: DeviceKind; label: string }> = [
  { value: 'workstation',         label: 'Workstation' },
  { value: 'server',              label: 'Server' },
  { value: 'printer',             label: 'Printer' },
  { value: 'mobile',              label: 'Mobile' },
  { value: 'iot',                 label: 'IoT' },
  { value: 'network-equipment',   label: 'Network equipment' },
];

interface DeviceKindOverrideMenuProps {
  anchorEl: HTMLElement | null;
  device: Device;
  onClose: () => void;
  onUpdated: (device: Device) => void;
}

export const DeviceKindOverrideMenu: React.FC<DeviceKindOverrideMenuProps> = ({
  anchorEl,
  device,
  onClose,
  onUpdated,
}) => {
  const pushToast = useToast();
  const [saving, setSaving] = useState(false);

  const handleSelect = async (kind: DeviceKind | null) => {
    setSaving(true);
    try {
      const updated = await deviceKindApi.override(device.id, kind);
      onUpdated(updated);
      const label = kind ?? 'cleared';
      pushToast(`Device kind set to ${label}.`, 'success');
    } catch (err) {
      const msg =
        err instanceof ApiError
          ? err.message
          : err instanceof Error
          ? err.message
          : 'Failed to update device kind.';
      pushToast(msg, 'error');
    } finally {
      setSaving(false);
      onClose();
    }
  };

  return (
    <Menu
      anchorEl={anchorEl}
      open={Boolean(anchorEl)}
      onClose={onClose}
      aria-label="Override device kind"
    >
      {saving ? (
        <MenuItem disabled>
          <CircularProgress size={16} sx={{ mr: 1 }} />
          Saving...
        </MenuItem>
      ) : (
        <>
          {KIND_OPTIONS.map(({ value, label }) => (
            <MenuItem
              key={value}
              onClick={() => handleSelect(value)}
              selected={device.device_kind === value}
              aria-label={`Set kind to ${label}`}
            >
              <ListItemText primary={label} />
            </MenuItem>
          ))}
          <Divider />
          <MenuItem
            onClick={() => handleSelect(null)}
            aria-label="Clear classification"
          >
            <ListItemIcon>
              <ClearIcon fontSize="small" />
            </ListItemIcon>
            <ListItemText primary="Clear classification" />
          </MenuItem>
        </>
      )}
    </Menu>
  );
};
