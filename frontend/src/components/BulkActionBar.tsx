// BulkActionBar - sticky toolbar that appears when grid rows are selected.
//
// Shows the count of selected devices and offers "Delete selected" and
// "Rescan selected" actions, each guarded by a confirmation dialog.
// Calls back to the parent via onBulkAction; the parent owns the API call
// and Snackbar feedback so this component stays purely presentational.

import React, { useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  Typography,
} from '@mui/material';
import {
  Delete as DeleteIcon,
  Refresh as RescanIcon,
  Close as CloseIcon,
} from '@mui/icons-material';

export type BulkAction = 'delete' | 'rescan';

interface BulkActionBarProps {
  selectedCount: number;
  onBulkAction: (action: BulkAction) => Promise<void>;
  onClear: () => void;
  disabled?: boolean;
}

// Confirmation text per action.
const CONFIRM: Record<BulkAction, (n: number) => string> = {
  delete: (n) =>
    `Delete ${n} device${n !== 1 ? 's' : ''}? This cannot be undone.`,
  rescan: (n) =>
    `Rescan ${n} device${n !== 1 ? 's' : ''}? The scanner will run against` +
    ` each device's switch.`,
};

export const BulkActionBar: React.FC<BulkActionBarProps> = ({
  selectedCount,
  onBulkAction,
  onClear,
  disabled = false,
}) => {
  const [pendingAction, setPendingAction] = useState<BulkAction | null>(null);
  const [acting, setActing] = useState(false);

  if (selectedCount === 0) return null;

  const handleConfirm = async () => {
    if (!pendingAction) return;
    setActing(true);
    try {
      await onBulkAction(pendingAction);
    } finally {
      setActing(false);
      setPendingAction(null);
    }
  };

  const handleCancel = () => {
    if (!acting) setPendingAction(null);
  };

  return (
    <>
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          gap: 2,
          mb: 2,
          px: 2,
          py: 1,
          bgcolor: 'primary.50',
          border: 1,
          borderColor: 'primary.200',
          borderRadius: 1,
          flexWrap: 'wrap',
        }}
      >
        <Typography
          variant="body2"
          sx={{
            fontWeight: "medium",
            flexGrow: 1
          }}>
          {selectedCount} device{selectedCount !== 1 ? 's' : ''} selected
        </Typography>

        <Button
          size="small"
          variant="outlined"
          color="error"
          startIcon={<DeleteIcon />}
          onClick={() => setPendingAction('delete')}
          disabled={disabled || acting}
        >
          Delete selected
        </Button>

        <Button
          size="small"
          variant="outlined"
          color="primary"
          startIcon={<RescanIcon />}
          onClick={() => setPendingAction('rescan')}
          disabled={disabled || acting}
        >
          Rescan selected
        </Button>

        <Button
          size="small"
          variant="text"
          color="inherit"
          startIcon={<CloseIcon />}
          onClick={onClear}
          disabled={acting}
        >
          Clear
        </Button>
      </Box>
      {/* Confirmation dialog */}
      <Dialog
        open={pendingAction !== null}
        onClose={handleCancel}
        aria-labelledby="bulk-action-dialog-title"
      >
        <DialogTitle id="bulk-action-dialog-title">
          Confirm{' '}
          {pendingAction === 'delete' ? 'Delete' : 'Rescan'}
        </DialogTitle>
        <DialogContent>
          {pendingAction && (
            <DialogContentText>
              {CONFIRM[pendingAction](selectedCount)}
            </DialogContentText>
          )}
          {pendingAction === 'delete' && (
            <Alert severity="warning" sx={{ mt: 1 }}>
              Deleted devices are permanently removed. Device history
              observations are retained for forensic queries.
            </Alert>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={handleCancel} disabled={acting}>
            Cancel
          </Button>
          <Button
            onClick={handleConfirm}
            color={pendingAction === 'delete' ? 'error' : 'primary'}
            variant="contained"
            disabled={acting}
            autoFocus
          >
            {acting
              ? 'Working...'
              : pendingAction === 'delete'
              ? 'Delete'
              : 'Rescan'}
          </Button>
        </DialogActions>
      </Dialog>
    </>
  );
};
