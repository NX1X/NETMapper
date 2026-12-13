// EmptyState - reusable empty-list placeholder with optional action button.
// Used across Devices, Switches, Alerts, Schedules, and activity feed pages.
//
// Supports a `variant: 'empty' | 'error'` prop.
//   - 'empty' (default): inbox icon, neutral copy, optional CTA.
//   - 'error': red warning icon, sanitised error message, "Retry" button via
//     `onRetry` prop (or the generic `action` prop). The description is
//     rendered as a user-readable string, never as a raw stack trace.

import React from 'react';
import { Box, Button, Typography } from '@mui/material';
import {
  InboxOutlined as EmptyIcon,
  ErrorOutlined as ErrorIcon,
} from '@mui/icons-material';

interface EmptyStateProps {
  /** 'empty' (default) shows an inbox icon; 'error' shows a red error icon. */
  variant?: 'empty' | 'error';
  icon?: React.ReactNode;
  title: string;
  description?: string;
  /** Shorthand for the primary action in the 'error' variant: a "Retry" button. */
  onRetry?: () => void;
  action?: {
    label: string;
    onClick: () => void;
  };
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  variant = 'empty',
  icon,
  title,
  description,
  onRetry,
  action,
}) => {
  const isError = variant === 'error';

  // Sanitise: never expose raw stack traces or [object Object] to the user.
  const safeDescription = React.useMemo(() => {
    if (!description) return undefined;
    // If description somehow contains a stack trace marker, surface a generic
    // message. Otherwise pass through as-is (the caller is responsible for
    // formatting the error.message string, not the full error object).
    if (description.includes('    at ') || description.startsWith('[object')) {
      return 'An unexpected error occurred. Please try again.';
    }
    return description;
  }, [description]);

  // Determine the primary action: onRetry wins for error variant, then action.
  const primaryAction = onRetry
    ? { label: 'Retry', onClick: onRetry }
    : action;

  return (
    <Box
      sx={{
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        py: 6,
        px: 2,
        color: isError ? 'error.main' : 'text.secondary',
      }}
      data-testid={isError ? 'error-state' : 'empty-state'}
      role={isError ? 'alert' : undefined}
      aria-live={isError ? 'assertive' : undefined}
    >
      <Box sx={{ mb: 1.5, opacity: isError ? 0.8 : 0.4, fontSize: 56 }}>
        {icon ?? (isError ? (
          <ErrorIcon sx={{ fontSize: 'inherit', color: 'error.main' }} />
        ) : (
          <EmptyIcon sx={{ fontSize: 'inherit' }} />
        ))}
      </Box>
      <Typography
        variant="h6"
        align="center"
        gutterBottom
        color={isError ? 'error' : 'inherit'}
      >
        {title}
      </Typography>
      {safeDescription && (
        <Typography
          variant="body2"
          align="center"
          color={isError ? 'error.main' : 'text.secondary'}
          sx={{ mb: 2, maxWidth: 400 }}
        >
          {safeDescription}
        </Typography>
      )}
      {primaryAction && (
        <Button
          variant="contained"
          color={isError ? 'error' : 'primary'}
          onClick={primaryAction.onClick}
          sx={{ mt: 1 }}
        >
          {primaryAction.label}
        </Button>
      )}
    </Box>
  );
};
