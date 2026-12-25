// EmptyState - the one placeholder for an empty list, table or chart.
//
// Field Notebook style: a small line drawing (stroke only, aria-hidden), a
// short title in the serif face, one plain sentence, and at most one next
// action. Colours come from the theme palette, so dark mode follows.
//
// Rules for callers:
//   - The sentence says what will fill the page, in plain words.
//   - Pass `action` only when the user is allowed to do it (usePermissions).
//     Otherwise say who can, for example "Ask an administrator to ...".
//   - Use `href` (a hash route such as '#/switches') for a link to another
//     page, and `onClick` for an action on this page (open a dialog).
//   - Use `compact` inside a chart card or a small panel.
//
// The 'error' variant keeps the red warning icon, a sanitised message and a
// "Retry" button (`onRetry`). The description is shown as a user-readable
// string, never as a raw stack trace.

import React from 'react';
import { Box, Button, Typography } from '@mui/material';
import { ErrorOutlined as ErrorIcon } from '@mui/icons-material';
import { EmptyStateDrawing, type EmptyDrawing } from './emptyStateDrawings';

export type { EmptyDrawing } from './emptyStateDrawings';

/** The one next action: a button (onClick) or a link (href). */
export type EmptyStateAction =
  | { label: string; onClick: () => void; href?: undefined; icon?: React.ReactNode }
  | { label: string; href: string; onClick?: undefined; icon?: React.ReactNode };

export interface EmptyStateProps {
  /** 'empty' (default) shows a line drawing; 'error' shows a red error icon. */
  variant?: 'empty' | 'error';
  /** Which line drawing to show. Defaults to an open notebook. */
  drawing?: EmptyDrawing;
  /** Replaces the drawing (kept for callers that pass their own icon). */
  icon?: React.ReactNode;
  title: string;
  /** One plain sentence. */
  description?: string;
  /** Shorthand for the primary action in the 'error' variant: a "Retry" button. */
  onRetry?: () => void;
  action?: EmptyStateAction;
  /** Smaller drawing and less padding, for chart cards and small panels. */
  compact?: boolean;
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  variant = 'empty',
  drawing = 'notebook',
  icon,
  title,
  description,
  onRetry,
  action,
  compact = false,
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

  // Determine the primary action: onRetry wins, then action.
  const primaryAction: EmptyStateAction | undefined = onRetry
    ? { label: 'Retry', onClick: onRetry }
    : action;

  const renderVisual = () => {
    if (icon) {
      return <Box sx={{ fontSize: compact ? 40 : 56, opacity: 0.6, lineHeight: 0 }}>{icon}</Box>;
    }
    if (isError) {
      return <ErrorIcon sx={{ fontSize: compact ? 40 : 56, color: 'error.main' }} />;
    }
    return (
      <Box sx={{ color: 'primary.main', lineHeight: 0 }}>
        <EmptyStateDrawing drawing={drawing} width={compact ? 72 : 112} />
      </Box>
    );
  };

  return (
    <Box
      sx={{
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        textAlign: 'center',
        py: compact ? 2 : 6,
        px: 2,
      }}
      data-testid={isError ? 'error-state' : 'empty-state'}
      role={isError ? 'alert' : undefined}
      aria-live={isError ? 'assertive' : undefined}
    >
      <Box sx={{ mb: compact ? 1 : 1.5 }}>{renderVisual()}</Box>
      {/* A paragraph styled as a small serif title, not a heading element,
          so the page's heading outline stays the same. */}
      <Typography
        component="p"
        variant="h6"
        sx={{
          fontFamily: (theme) => theme.typography.h4.fontFamily,
          fontSize: compact ? '1rem' : '1.125rem',
          color: isError ? 'error.main' : 'text.primary',
          mb: 0.5,
        }}
      >
        {title}
      </Typography>
      {safeDescription && (
        <Typography
          variant="body2"
          sx={{ color: isError ? 'error.main' : 'text.secondary', maxWidth: 420, mb: 1 }}
        >
          {safeDescription}
        </Typography>
      )}
      {primaryAction &&
        (primaryAction.href !== undefined ? (
          <Button
            variant="contained"
            href={primaryAction.href}
            startIcon={primaryAction.icon}
            size={compact ? 'small' : 'medium'}
            sx={{ mt: 1 }}
          >
            {primaryAction.label}
          </Button>
        ) : (
          <Button
            variant="contained"
            color={isError ? 'error' : 'primary'}
            onClick={primaryAction.onClick}
            startIcon={primaryAction.icon}
            size={compact ? 'small' : 'medium'}
            sx={{ mt: 1 }}
          >
            {primaryAction.label}
          </Button>
        ))}
    </Box>
  );
};
