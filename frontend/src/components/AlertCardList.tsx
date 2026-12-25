// AlertCardList - the Alerts page at phone width: one card per alert in
// place of the DataGrid. Each card has the severity (word and icon), the
// title, the object, the time and the "why" line if the alert has one.
// Actions are plain buttons with 44 px targets; there is no swipe.

import React, { useId, useState } from 'react';
import { Box, Button, Card, CardContent, Chip, Stack, Typography } from '@mui/material';
import {
  CheckCircle as AckIcon,
  Delete as DeleteIcon,
  History as HistoryIcon,
  NotificationsActive as OpenIcon,
} from '@mui/icons-material';
import type { AppAlert } from '../types';
import { RelativeDate } from './RelativeDate';
import { SeverityMark } from './SeverityMark';
import { alertObject, alertWhy } from '../utils/alertText';

/** Cards shown before the "Show more" button. */
export const ALERT_CARD_PAGE = 50;

export interface AlertCardListProps {
  alerts: AppAlert[];
  canAck: boolean;
  canDelete: boolean;
  /** Shows the "Deliveries" button (admin only). */
  showDeliveries: boolean;
  onAcknowledge: (id: number) => void;
  onDelete: (id: number) => void;
  onDeliveries: (id: number) => void;
}

const TOUCH = { minHeight: 44 } as const;

const AlertCard: React.FC<Omit<AlertCardListProps, 'alerts'> & { alert: AppAlert }> = ({
  alert,
  canAck,
  canDelete,
  showDeliveries,
  onAcknowledge,
  onDelete,
  onDeliveries,
}) => {
  const titleId = useId();
  const why = alertWhy(alert);
  const hasActions = (canAck && !alert.is_acknowledged) || canDelete || showDeliveries;
  return (
    <Card component="li" variant="outlined" aria-labelledby={titleId} data-testid="alert-card">
      <CardContent sx={{ pb: '12px !important' }}>
        <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', alignItems: 'center', mb: 1 }}>
          <SeverityMark severity={alert.severity} />
          <Chip
            size="small"
            variant="outlined"
            icon={alert.is_acknowledged ? <AckIcon /> : <OpenIcon />}
            label={alert.is_acknowledged ? 'Acknowledged' : 'Open'}
          />
          <Typography variant="caption" sx={{ color: 'text.secondary', ml: 'auto' }}>
            <RelativeDate value={alert.created_at} />
          </Typography>
        </Box>
        <Typography
          id={titleId}
          variant="subtitle1"
          component="h2"
          sx={{ fontWeight: 600, overflowWrap: 'anywhere' }}
        >
          {alert.title}
        </Typography>
        <Typography variant="body2" sx={{ color: 'text.secondary', overflowWrap: 'anywhere' }}>
          {alertObject(alert)}
        </Typography>
        {why && (
          <Typography variant="body2" sx={{ mt: 0.5, overflowWrap: 'anywhere' }} data-testid="alert-card-why">
            <strong>Why:</strong> {why}
          </Typography>
        )}
        {hasActions && (
          <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', mt: 1.5 }}>
            {canAck && !alert.is_acknowledged && (
              <Button
                variant="outlined"
                color="success"
                startIcon={<AckIcon />}
                onClick={() => onAcknowledge(alert.id)}
                aria-label={`Acknowledge ${alert.title}`}
                sx={TOUCH}
              >
                Acknowledge
              </Button>
            )}
            {showDeliveries && (
              <Button
                variant="text"
                startIcon={<HistoryIcon />}
                onClick={() => onDeliveries(alert.id)}
                aria-label={`Deliveries of ${alert.title}`}
                sx={TOUCH}
              >
                Deliveries
              </Button>
            )}
            {canDelete && (
              <Button
                variant="text"
                color="error"
                startIcon={<DeleteIcon />}
                onClick={() => onDelete(alert.id)}
                aria-label={`Delete ${alert.title}`}
                sx={TOUCH}
              >
                Delete
              </Button>
            )}
          </Box>
        )}
      </CardContent>
    </Card>
  );
};

export const AlertCardList: React.FC<AlertCardListProps> = ({ alerts, ...rest }) => {
  const [shown, setShown] = useState(ALERT_CARD_PAGE);
  const visible = alerts.slice(0, shown);
  return (
    <Box data-testid="alert-card-list">
      <Stack component="ul" spacing={1} sx={{ listStyle: 'none', m: 0, p: 0 }} aria-label="Alerts">
        {visible.map((a) => (
          <AlertCard key={a.id} alert={a} {...rest} />
        ))}
      </Stack>
      {alerts.length > shown && (
        <Button
          fullWidth
          variant="outlined"
          onClick={() => setShown((n) => n + ALERT_CARD_PAGE)}
          sx={{ ...TOUCH, mt: 1 }}
        >
          Show more ({alerts.length - shown} left)
        </Button>
      )}
    </Box>
  );
};
