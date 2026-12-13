// DeviceKindChip - small MUI Chip for rendering a device_kind value with
// a colour-coded label in a DataGrid cell. Clicking opens the override Menu.
//
// Smart device categorisation UI.

import React from 'react';
import { Chip } from '@mui/material';
import type { DeviceKind } from '../types';

type ChipColor = 'default' | 'primary' | 'secondary' | 'success' | 'info' | 'warning';

interface KindSpec {
  label: string;
  color: ChipColor;
  variant: 'filled' | 'outlined';
}

const KIND_SPEC: Record<string, KindSpec> = {
  workstation:        { label: 'Workstation',  color: 'primary',   variant: 'filled' },
  server:             { label: 'Server',        color: 'secondary', variant: 'filled' },
  printer:            { label: 'Printer',       color: 'default',   variant: 'filled' },
  mobile:             { label: 'Mobile',        color: 'info',      variant: 'filled' },
  iot:                { label: 'IoT',           color: 'warning',   variant: 'filled' },
  'network-equipment':{ label: 'Network',       color: 'success',   variant: 'filled' },
};

const UNKNOWN_SPEC: KindSpec = { label: 'Unknown', color: 'default', variant: 'outlined' };

interface DeviceKindChipProps {
  kind: DeviceKind | null | undefined;
  onClick?: (e: React.MouseEvent<HTMLDivElement>) => void;
  size?: 'small' | 'medium';
}

export const DeviceKindChip: React.FC<DeviceKindChipProps> = ({
  kind,
  onClick,
  size = 'small',
}) => {
  const spec = (kind && KIND_SPEC[kind]) ?? UNKNOWN_SPEC;

  return (
    <Chip
      label={spec.label}
      color={spec.color}
      variant={spec.variant}
      size={size}
      onClick={onClick}
      clickable={Boolean(onClick)}
      aria-label={`Device kind: ${spec.label}`}
      sx={{ fontWeight: 500 }}
    />
  );
};
