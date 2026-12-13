// BulkTagDialog - Dialog for adding/removing tags on multiple devices at once.
//
// Calls POST /devices/bulk-tag via deviceBulkTagApi.
// Tags are validated server-side (^[a-zA-Z0-9_-]{1,40}$); any 422 surfaces
// the backend's detail string in an Alert so the operator can fix the bad tag.

import React, { useState } from 'react';
import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Stack,
  TextField,
  Typography,
} from '@mui/material';
import { deviceBulkTagApi, ApiError } from '../services/api';
import type { DevicesBulkTagResponse } from '../types';
import { useToast } from '../hooks/useToast';

interface BulkTagDialogProps {
  open: boolean;
  selectedDeviceIds: number[];
  onClose: () => void;
  onSuccess: (result: DevicesBulkTagResponse) => void;
}

/** Parse a comma-or-space separated tag string into a trimmed, non-empty array. */
function parseTags(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((t) => t.trim())
    .filter(Boolean);
}

export const BulkTagDialog: React.FC<BulkTagDialogProps> = ({
  open,
  selectedDeviceIds,
  onClose,
  onSuccess,
}) => {
  const pushToast = useToast();
  const [addRaw, setAddRaw] = useState('');
  const [removeRaw, setRemoveRaw] = useState('');
  const [applying, setApplying] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleClose = () => {
    if (applying) return;
    setAddRaw('');
    setRemoveRaw('');
    setErrorMsg(null);
    onClose();
  };

  const handleApply = async () => {
    const addTags = parseTags(addRaw);
    const removeTags = parseTags(removeRaw);

    if (addTags.length === 0 && removeTags.length === 0) {
      setErrorMsg('Enter at least one tag to add or remove.');
      return;
    }

    setApplying(true);
    setErrorMsg(null);
    try {
      const result = await deviceBulkTagApi.bulkTag({
        device_ids: selectedDeviceIds,
        ...(addTags.length > 0 ? { add_tags: addTags } : {}),
        ...(removeTags.length > 0 ? { remove_tags: removeTags } : {}),
      });
      pushToast(`Updated ${result.updated} device${result.updated !== 1 ? 's' : ''}.`, 'success');
      setAddRaw('');
      setRemoveRaw('');
      onSuccess(result);
    } catch (err) {
      if (err instanceof ApiError && err.status === 422) {
        // Surface the backend's validation detail so the operator can fix it.
        const detail =
          typeof err.data === 'object' &&
          err.data !== null &&
          'detail' in err.data
            ? String((err.data as { detail: unknown }).detail)
            : err.message;
        setErrorMsg(detail);
      } else {
        setErrorMsg(
          err instanceof Error ? err.message : 'Unexpected error applying tags.'
        );
      }
    } finally {
      setApplying(false);
    }
  };

  return (
    <Dialog open={open} onClose={handleClose} maxWidth="xs" fullWidth>
      <DialogTitle>
        Tag{' '}
        {selectedDeviceIds.length} device{selectedDeviceIds.length !== 1 ? 's' : ''}
      </DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 0.5 }}>
          {errorMsg && (
            <Alert severity="error" onClose={() => setErrorMsg(null)}>
              {errorMsg}
            </Alert>
          )}
          <Typography variant="body2" sx={{
            color: "text.secondary"
          }}>
            Enter tags separated by commas or spaces. Tags must match{' '}
            <code>[a-zA-Z0-9_-]{'{1,40}'}</code>.
          </Typography>
          <TextField
            label="Add tags"
            placeholder="production, web-server"
            value={addRaw}
            onChange={(e) => setAddRaw(e.target.value)}
            fullWidth
            size="small"
            disabled={applying}
            slotProps={{
              htmlInput: { 'aria-label': 'Add tags input' }
            }}
          />
          <TextField
            label="Remove tags"
            placeholder="deprecated, old-label"
            value={removeRaw}
            onChange={(e) => setRemoveRaw(e.target.value)}
            fullWidth
            size="small"
            disabled={applying}
            slotProps={{
              htmlInput: { 'aria-label': 'Remove tags input' }
            }}
          />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={handleClose} disabled={applying}>
          Cancel
        </Button>
        <Button
          variant="contained"
          onClick={handleApply}
          disabled={applying}
          aria-label="Apply"
        >
          {applying ? 'Applying...' : 'Apply'}
        </Button>
      </DialogActions>
    </Dialog>
  );
};
