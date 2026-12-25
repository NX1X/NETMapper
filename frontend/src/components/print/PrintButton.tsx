// PrintButton - opens the browser's print dialog. The dialog can also
// save the page as a PDF. The button itself never prints.

import React from 'react';
import { Button, Tooltip } from '@mui/material';
import { Print as PrintIcon } from '@mui/icons-material';
import { phoneTouchTarget } from '../../theme/touch';

export interface PrintButtonProps {
  /** Accessible name and visible text. Defaults to "Print". */
  label?: string;
  /** Tooltip; says what lands on paper. */
  title?: string;
}

export const PrintButton: React.FC<PrintButtonProps> = ({
  label = 'Print',
  title = 'Print this page or save it as a PDF',
}) => (
  <Tooltip title={title} describeChild>
    <Button
      variant="outlined"
      startIcon={<PrintIcon />}
      onClick={() => window.print()}
      data-no-print="true"
      sx={phoneTouchTarget}
    >
      {label}
    </Button>
  </Tooltip>
);
