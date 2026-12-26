// SSH profile select for the Add/Edit switch form, and the warning chip
// the switch list shows for a switch whose effective profile is not strict.

import React from 'react';
import { Alert, Chip, MenuItem, TextField, Tooltip } from '@mui/material';
import { WarningAmber as WarningIcon } from '@mui/icons-material';
import type { GlobalSshProfile, SshProfile } from '../types';
import {
  SSH_PROFILE_OPTIONS,
  defaultProfileLabel,
  effectiveProfile,
  supportsLegacy,
  supportsTelnet,
} from '../utils/sshProfile';

/** Shared text: what the legacy profile gives up. */
export const LEGACY_RISK_TEXT =
  'Legacy allows SHA-1 key exchange, ssh-rsa (SHA-1) and DSA host keys, and CBC ciphers. ' +
  'These are weak: an attacker on the network path has a better chance to break the ' +
  'session and read the switch password. Use it only for switches that offer nothing else.';

interface SshProfileSelectProps {
  value: SshProfile;
  onChange: (value: SshProfile) => void;
  /** The device type chosen in the form. Telnet and legacy need a supported one. */
  deviceType: string | null;
  /** The global default SSH profile, for the "Default (strict)" label. */
  globalDefault?: GlobalSshProfile;
}

export const SshProfileSelect: React.FC<SshProfileSelectProps> = ({
  value,
  onChange,
  deviceType,
  globalDefault = 'strict',
}) => {
  const telnetAllowed = supportsTelnet(deviceType);
  const legacyAllowed = supportsLegacy(deviceType);
  const current = SSH_PROFILE_OPTIONS.find((opt) => opt.value === value);
  const telnetUnavailable = value === 'telnet' && !telnetAllowed;
  const legacyUnavailable = value === 'legacy' && !legacyAllowed;
  const effective = effectiveProfile(value, globalDefault, deviceType);
  const unavailable = (opt: SshProfile) =>
    (opt === 'telnet' && !telnetAllowed) || (opt === 'legacy' && !legacyAllowed);
  let helperText = current?.help;
  if (telnetUnavailable) {
    helperText =
      'Telnet is not available for this device type. Pick a device type with Telnet support.';
  } else if (legacyUnavailable) {
    helperText =
      'Legacy is not available for this device type. Pick a device type with legacy support.';
  } else if (value === 'default') {
    helperText = `Follows the default SSH profile for all switches, now ${effective}.`;
  }
  return (
    <>
      <TextField
        fullWidth
        select
        label="SSH profile"
        value={value}
        onChange={(e) => onChange(e.target.value as SshProfile)}
        error={telnetUnavailable || legacyUnavailable}
        helperText={helperText}
        slotProps={{ htmlInput: { 'data-testid': 'ssh-profile-select' } }}
      >
        {SSH_PROFILE_OPTIONS.map((opt) => (
          <MenuItem
            key={opt.value}
            value={opt.value}
            disabled={unavailable(opt.value) && value !== opt.value}
          >
            {opt.value === 'default' ? defaultProfileLabel(globalDefault) : opt.label}
            {unavailable(opt.value) ? ' (not for this device type)' : ''}
          </MenuItem>
        ))}
      </TextField>
      {value === 'telnet' && (
        <Alert severity="warning" data-testid="ssh-profile-telnet-warning">
          Telnet sends the user name, password and all data in clear text, and
          has no host key check. Use it only on an isolated management network.
        </Alert>
      )}
      {effective === 'legacy' && (
        <Alert severity="warning" data-testid="ssh-profile-legacy-warning">
          {LEGACY_RISK_TEXT}
        </Alert>
      )}
    </>
  );
};

type ChipProfile = Exclude<SshProfile, 'strict' | 'default'>;

const CHIP_TOOLTIP: Record<ChipProfile, string> = {
  compat:
    'SSH profile compat: older ciphers and MACs (CBC, SHA1) are allowed. Use strict when the switch supports it.',
  legacy:
    'SSH profile legacy: SHA-1 key exchange, ssh-rsa (SHA-1) and DSA host keys are allowed. Weak; use only for switches that offer nothing else.',
  telnet:
    'SSH profile telnet: the password and all data go over the network in clear text.',
};

const CHIP_LABEL: Record<ChipProfile, string> = {
  compat: 'Compat',
  legacy: 'Legacy',
  telnet: 'Telnet',
};

/**
 * Warning chip for a weaker profile. Pass the effective profile (the
 * switch's ssh_profile_effective). Renders nothing for strict.
 */
export const SshProfileChip: React.FC<{ profile: SshProfile | null | undefined }> = ({
  profile,
}) => {
  if (profile !== 'compat' && profile !== 'legacy' && profile !== 'telnet') return null;
  return (
    <Tooltip title={CHIP_TOOLTIP[profile]}>
      <Chip
        size="small"
        icon={<WarningIcon />}
        label={CHIP_LABEL[profile]}
        color={profile === 'compat' ? 'warning' : 'error'}
        variant="outlined"
        data-testid="ssh-profile-chip"
        data-profile={profile}
      />
    </Tooltip>
  );
};
