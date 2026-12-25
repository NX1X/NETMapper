// Small "New" chip for rows that appeared after the user's previous visit.

import React from 'react';
import { Chip } from '@mui/material';

interface NewMarkProps {
  /** What is new, for screen readers ("New since your last visit"). */
  title?: string;
}

export const NewMark: React.FC<NewMarkProps> = ({
  title = 'New since your last visit',
}) => (
  <Chip
    label="New"
    size="small"
    color="primary"
    variant="outlined"
    title={title}
    aria-label={title}
    data-testid="new-mark"
    sx={{ ml: 0.75, height: 20, fontSize: '0.7rem', flexShrink: 0 }}
  />
);
