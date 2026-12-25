// "Why" panel for one alert: why it fired, in plain words.
//
// Reads AppAlert.why (stored when the alert was created). Alerts from
// before this field existed show "No details recorded for this alert".

import React from 'react';
import {
  Box,
  Divider,
  Drawer,
  IconButton,
  Link,
  Stack,
  Typography,
} from '@mui/material';
import { Close as CloseIcon } from '@mui/icons-material';
import type { AlertWhy, AppAlert } from '../types';
import { usePermissions } from '../hooks/usePermissions';
import { absoluteDate } from '../utils/relativeDate';

const fmtNumber = (value: number | string | null | undefined): string | null => {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'number') {
    return Number.isInteger(value) ? String(value) : value.toFixed(2).replace(/\.?0+$/, '');
  }
  return value;
};

const withUnit = (value: string | null, unit: string | null | undefined): string | null => {
  if (value === null) return null;
  if (!unit) return value;
  return unit === '%' ? `${value}%` : `${value} ${unit}`;
};

const SOURCE_LABEL: Record<string, string> = {
  anomaly_scoring: 'Anomaly scoring',
  anomaly_detector: 'Anomaly detector',
  alert_rule: 'Alert rule',
  rule_test: 'Rule test',
};

interface TargetLink {
  href: string;
  label: string;
}

/** Where the "affected object" link goes, or null when there is none. */
const targetLink = (why: AlertWhy): TargetLink | null => {
  const t = why.target;
  if (!t || !t.type) return null;
  if (t.type === 'switch' && t.id !== null && t.id !== undefined) {
    return {
      href: `#/devices?switch_id=${encodeURIComponent(String(t.id))}`,
      label: 'Show devices on this switch',
    };
  }
  if (t.type === 'device' && t.name) {
    return {
      href: `#/devices?search=${encodeURIComponent(t.name)}`,
      label: 'Show this device',
    };
  }
  if (t.type === 'network') {
    return { href: '#/devices', label: 'Show all devices' };
  }
  return null;
};

const Row: React.FC<{ label: string; value: React.ReactNode | null }> = ({
  label,
  value,
}) =>
  value === null || value === undefined || value === '' ? null : (
    <Box sx={{ display: 'flex', gap: 2, py: 0.5 }}>
      <Typography
        variant="body2"
        component="dt"
        sx={{ color: 'text.secondary', minWidth: 130, flexShrink: 0 }}
      >
        {label}
      </Typography>
      <Typography variant="body2" component="dd" sx={{ m: 0, wordBreak: 'break-word' }}>
        {value}
      </Typography>
    </Box>
  );

interface AlertWhyDetailsProps {
  alert: AppAlert;
}

/** The details, without the drawer (reused by tests and other views). */
export const AlertWhyDetails: React.FC<AlertWhyDetailsProps> = ({ alert }) => {
  const { can } = usePermissions();
  const why = alert.why ?? null;

  if (!why) {
    return (
      <Typography variant="body2" sx={{ color: 'text.secondary' }} data-testid="why-empty">
        No details recorded for this alert.
      </Typography>
    );
  }

  const target = why.target;
  const targetText = target
    ? [target.type, target.name ?? (target.id !== null ? `#${target.id}` : null)]
        .filter(Boolean)
        .join(' ') + (target.port ? `, port ${target.port}` : '')
    : null;
  const link = targetLink(why);
  const canFollowTarget = can('devices:read');
  // Detectors have a name but no rule id: only real rules get the link.
  const canFollowRule =
    why.rule?.id !== null && why.rule?.id !== undefined && can('alert_rules:read');
  const model = why.model;
  const range =
    model && model.expected_low !== null && model.expected_high !== null
      ? withUnit(
          `${fmtNumber(model.expected_low)} to ${fmtNumber(model.expected_high)}`,
          model.unit
        )
      : null;

  return (
    <Box data-testid="why-details">
      <Typography variant="body1" sx={{ mb: 2 }}>
        {why.summary}
      </Typography>
      <Box component="dl" sx={{ m: 0 }}>
        <Row
          label="Rule"
          value={
            why.rule?.name ? (
              canFollowRule ? (
                <Link href="#/alerting-settings" underline="hover">
                  {why.rule.name}
                </Link>
              ) : (
                why.rule.name
              )
            ) : null
          }
        />
        <Row label="Source" value={why.source ? SOURCE_LABEL[why.source] ?? why.source : null} />
        <Row label="Condition" value={why.condition} />
        <Row label="Threshold" value={withUnit(fmtNumber(why.threshold), why.unit)} />
        <Row label="Observed" value={withUnit(fmtNumber(why.observed), why.unit)} />
        <Row label="Time window" value={why.window} />
        <Row
          label="Concerns"
          value={
            targetText ? (
              link && canFollowTarget ? (
                <Link href={link.href} underline="hover" aria-label={link.label}>
                  {targetText}
                </Link>
              ) : (
                targetText
              )
            ) : null
          }
        />
        <Row label="Started" value={why.started_at ? absoluteDate(why.started_at) : null} />
      </Box>
      {model && (
        <>
          <Divider sx={{ my: 2 }} />
          <Typography variant="subtitle2" gutterBottom>
            Model: {model.label ?? model.name}
          </Typography>
          <Box component="dl" sx={{ m: 0 }}>
            <Row label="Reason" value={model.reason} />
            <Row label="Expected range" value={range} />
            <Row label="Actual" value={withUnit(fmtNumber(model.actual), model.unit)} />
            <Row label="Score" value={fmtNumber(model.score)} />
          </Box>
        </>
      )}
      {(link && canFollowTarget) || canFollowRule ? (
        <Stack direction="row" spacing={2} sx={{ mt: 2 }}>
          {canFollowRule && (
            <Link href="#/alerting-settings" underline="hover">
              Open alert rules
            </Link>
          )}
          {link && canFollowTarget && (
            <Link href={link.href} underline="hover">
              {link.label}
            </Link>
          )}
        </Stack>
      ) : null}
    </Box>
  );
};

interface AlertWhyPanelProps {
  alert: AppAlert | null;
  onClose: () => void;
}

/** Right-side drawer with the "Why" details of one alert. */
export const AlertWhyPanel: React.FC<AlertWhyPanelProps> = ({ alert, onClose }) => (
  <Drawer
    anchor="right"
    open={alert !== null}
    onClose={onClose}
    slotProps={{ paper: { sx: { width: { xs: '100%', sm: 520 }, p: 2 } } }}
  >
    <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1 }}>
      <Typography variant="h6" component="h2">
        Why this alert fired
      </Typography>
      <IconButton size="small" onClick={onClose} aria-label="close why panel">
        <CloseIcon fontSize="small" />
      </IconButton>
    </Box>
    {alert && (
      <>
        <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>
          {alert.title}
        </Typography>
        <AlertWhyDetails alert={alert} />
      </>
    )}
  </Drawer>
);
