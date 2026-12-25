// SeverityMark - alert severity as a word and an icon with its own shape.
// Colour is never the only cue: info, warning and critical each have a
// different icon, and the word is always there.

import React from 'react';
import { Chip, type ChipProps } from '@mui/material';
import {
  ErrorOutlined as CriticalIcon,
  InfoOutlined as InfoIcon,
  WarningAmberOutlined as WarningIcon,
  HelpOutlined as UnknownIcon,
} from '@mui/icons-material';
import { severityLabel } from '../utils/alertText';

const META: Record<string, { color: ChipProps['color']; icon: React.ReactElement }> = {
  info: { color: 'info', icon: <InfoIcon /> },
  warning: { color: 'warning', icon: <WarningIcon /> },
  critical: { color: 'error', icon: <CriticalIcon /> },
  error: { color: 'error', icon: <CriticalIcon /> },
};

export const SeverityMark: React.FC<{ severity: string }> = ({ severity }) => {
  const meta = META[severity] ?? { color: 'default' as const, icon: <UnknownIcon /> };
  return (
    <Chip
      icon={meta.icon}
      label={severityLabel(severity)}
      color={meta.color}
      size="small"
      data-testid={`severity-${severity}`}
    />
  );
};
