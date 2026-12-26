// SSH profile select for the Add/Edit switch form, and the warning chip
// the switch list shows for a switch that is not on the strict profile.

import React from 'react';
import { Alert, Chip, MenuItem, TextField, Tooltip } from '@mui/material';
import { WarningAmber as WarningIcon } from '@mui/icons-material';
import type { SshProfile } from '../types';
import { SSH_PROFILE_OPTIONS, supportsTelnet } from '../utils/sshProfile';

interface SshProfileSelectProps {
  value: SshProfile;
  onChange: (value: SshProfile) => void;
  /** The device type chosen in the form. Telnet needs one with a driver. */
  deviceType: string | null;
}

export const SshProfileSelect: React.FC<SshProfileSelectProps> = ({
  value,
  onChange,
  deviceType,
}) => {
  const telnetAllowed = supportsTelnet(deviceType);
  const current = SSH_PROFILE_OPTIONS.find((opt) => opt.value === value);
  const telnetUnavailable = value === 'telnet' && !telnetAllowed;
  return (
    <>
      <TextField
        fullWidth
        select
        label="SSH profile"
        value={value}
        onChange={(e) => onChange(e.target.value as SshProfile)}
        error={telnetUnavailable}
        helperText={
          telnetUnavailable
            ? 'Telnet is not available for this device type. Pick a device type with Telnet support.'
            : current?.help
        }
        slotProps={{ htmlInput: { 'data-testid': 'ssh-profile-select' } }}
      >
        {SSH_PROFILE_OPTIONS.map((opt) => (
          <MenuItem
            key={opt.value}
            value={opt.value}
            disabled={opt.value === 'telnet' && !telnetAllowed && value !== 'telnet'}
          >
            {opt.label}
            {opt.value === 'telnet' && !telnetAllowed ? ' (not for this device type)' : ''}
          </MenuItem>
        ))}
      </TextField>
      {value === 'telnet' && (
        <Alert severity="warning" data-testid="ssh-profile-telnet-warning">
          Telnet sends the user name, password and all data in clear text, and
          has no host key check. Use it only on an isolated management network.
        </Alert>
      )}
    </>
  );
};

const CHIP_TOOLTIP: Record<Exclude<SshProfile, 'strict'>, string> = {
  compat:
    'SSH profile compat: older ciphers and MACs (CBC, SHA1) are allowed. Use strict when the switch supports it.',
  telnet:
    'SSH profile telnet: the password and all data go over the network in clear text.',
};

/** Warning chip for a non-strict profile. Renders nothing for strict. */
export const SshProfileChip: React.FC<{ profile: SshProfile | null | undefined }> = ({
  profile,
}) => {
  if (profile !== 'compat' && profile !== 'telnet') return null;
  return (
    <Tooltip title={CHIP_TOOLTIP[profile]}>
      <Chip
        size="small"
        icon={<WarningIcon />}
        label={profile === 'telnet' ? 'Telnet' : 'Compat'}
        color={profile === 'telnet' ? 'error' : 'warning'}
        variant="outlined"
        data-testid="ssh-profile-chip"
        data-profile={profile}
      />
    </Tooltip>
  );
};
