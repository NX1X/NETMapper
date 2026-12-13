// AiPromptTemplateLibrary
//
// DataGrid listing of AI prompt templates (own + org-wide).
// Create / Edit / Delete via dialogs.
//
// Endpoints consumed:
//   GET    /ai/prompt-templates
//   POST   /ai/prompt-templates   (CSRF)
//   PUT    /ai/prompt-templates/{id}  (CSRF)
//   DELETE /ai/prompt-templates/{id} (CSRF)
//
// Security: no dangerouslySetInnerHTML, no eval, no localStorage.

import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControl,
  IconButton,
  InputLabel,
  MenuItem,
  Select,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  Add as AddIcon,
  Delete as DeleteIcon,
  Edit as EditIcon,
} from '@mui/icons-material';
import { DataGrid } from '@mui/x-data-grid';
import type { GridColDef } from '@mui/x-data-grid';
import { aiPromptTemplateApi } from '../services/api';
import { useToast } from '../hooks/useToast';
import type { AiPromptTemplate, AiPromptTemplateInput, AiPromptTemplatePatch } from '../types';
import { formatDistanceToNow } from 'date-fns';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function relTime(iso: string): string {
  try {
    return formatDistanceToNow(new Date(iso), { addSuffix: true });
  } catch {
    return iso;
  }
}

// ---------------------------------------------------------------------------
// Create / Edit dialog
// ---------------------------------------------------------------------------

interface TemplateFormState {
  name: string;
  body: string;
  scope: 'mine' | 'org';
}

const defaultForm = (): TemplateFormState => ({
  name: '',
  body: '',
  scope: 'mine',
});

interface TemplateDialogProps {
  open: boolean;
  editing: AiPromptTemplate | null;
  userRole?: string;
  onClose: () => void;
  onSaved: (tpl: AiPromptTemplate) => void;
}

const TemplateDialog: React.FC<TemplateDialogProps> = ({
  open,
  editing,
  userRole,
  onClose,
  onSaved,
}) => {
  const [form, setForm] = useState<TemplateFormState>(defaultForm);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const pushToast = useToast();

  // Reset form when dialog opens or editing target changes.
  useEffect(() => {
    if (open) {
      if (editing) {
        setForm({
          name: editing.name,
          body: editing.body,
          scope: editing.user_id === null ? 'org' : 'mine',
        });
      } else {
        setForm(defaultForm());
      }
      setError(null);
    }
  }, [open, editing]);

  const handleSubmit = async () => {
    if (!form.name.trim()) {
      setError('Name is required.');
      return;
    }
    if (!form.body.trim()) {
      setError('Body is required.');
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      let saved: AiPromptTemplate;
      if (editing) {
        const patch: AiPromptTemplatePatch = {
          name: form.name.trim(),
          body: form.body.trim(),
        };
        saved = await aiPromptTemplateApi.update(editing.id, patch);
        pushToast('Template updated', 'success');
      } else {
        const input: AiPromptTemplateInput = {
          name: form.name.trim(),
          body: form.body.trim(),
          scope: form.scope,
        };
        saved = await aiPromptTemplateApi.create(input);
        pushToast('Template created', 'success');
      }
      onSaved(saved);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Save failed');
    } finally {
      setSubmitting(false);
    }
  };

  const isAdmin = userRole === 'admin';

  return (
    <Dialog
      open={open}
      onClose={onClose}
      maxWidth="sm"
      fullWidth
      aria-labelledby="template-dialog-title"
    >
      <DialogTitle id="template-dialog-title">
        {editing ? 'Edit template' : 'New template'}
      </DialogTitle>
      <DialogContent>
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: 0.5 }}>
          {error && (
            <Alert severity="error" onClose={() => setError(null)}>
              {error}
            </Alert>
          )}
          <TextField
            label="Name"
            size="small"
            fullWidth
            required
            value={form.name}
            onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))}
            slotProps={{
              htmlInput: { maxLength: 120, 'aria-label': 'Template name' }
            }}
          />
          <TextField
            label="Body"
            size="small"
            fullWidth
            required
            multiline
            rows={4}
            value={form.body}
            onChange={(e) => setForm((f) => ({ ...f, body: e.target.value }))}
            slotProps={{
              htmlInput: { maxLength: 4000, 'aria-label': 'Template body' }
            }}
          />
          {/* Scope is only shown when creating (not editing) */}
          {!editing && (
            <FormControl size="small" fullWidth>
              <InputLabel id="scope-label">Scope</InputLabel>
              <Select
                labelId="scope-label"
                label="Scope"
                value={form.scope}
                onChange={(e) =>
                  setForm((f) => ({
                    ...f,
                    scope: e.target.value as 'mine' | 'org',
                  }))
                }
                inputProps={{ 'aria-label': 'Template scope' }}
              >
                <MenuItem value="mine">My templates</MenuItem>
                <MenuItem value="org" disabled={!isAdmin}>
                  <Tooltip
                    title={isAdmin ? '' : 'Admin role required to create org-wide templates'}
                    placement="right"
                  >
                    <span>Organisation</span>
                  </Tooltip>
                </MenuItem>
              </Select>
            </FormControl>
          )}
        </Box>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} disabled={submitting}>
          Cancel
        </Button>
        <Button
          variant="contained"
          onClick={() => void handleSubmit()}
          disabled={submitting}
        >
          {submitting ? <CircularProgress size={18} /> : editing ? 'Save' : 'Create'}
        </Button>
      </DialogActions>
    </Dialog>
  );
};

// ---------------------------------------------------------------------------
// Delete confirmation dialog
// ---------------------------------------------------------------------------

interface DeleteDialogProps {
  open: boolean;
  templateName: string;
  onConfirm: () => void;
  onClose: () => void;
}

const DeleteDialog: React.FC<DeleteDialogProps> = ({
  open,
  templateName,
  onConfirm,
  onClose,
}) => (
  <Dialog
    open={open}
    onClose={onClose}
    maxWidth="xs"
    fullWidth
    aria-labelledby="delete-template-title"
  >
    <DialogTitle id="delete-template-title">Delete template?</DialogTitle>
    <DialogContent>
      <Typography variant="body2">
        Delete template &quot;{templateName}&quot;? This cannot be undone.
      </Typography>
    </DialogContent>
    <DialogActions>
      <Button onClick={onClose}>Cancel</Button>
      <Button variant="contained" color="error" onClick={onConfirm}>
        Delete
      </Button>
    </DialogActions>
  </Dialog>
);

// ---------------------------------------------------------------------------
// Main component
// ---------------------------------------------------------------------------

export interface AiPromptTemplateLibraryProps {
  userRole?: string;
}

export const AiPromptTemplateLibrary: React.FC<AiPromptTemplateLibraryProps> = ({
  userRole,
}) => {
  const [templates, setTemplates] = useState<AiPromptTemplate[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Dialog state
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<AiPromptTemplate | null>(null);

  // Delete dialog state
  const [deleteTarget, setDeleteTarget] = useState<AiPromptTemplate | null>(null);
  const [deleting, setDeleting] = useState(false);

  const pushToast = useToast();

  const loadTemplates = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const data = await aiPromptTemplateApi.list();
      setTemplates(data);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to load templates');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadTemplates();
  }, [loadTemplates]);

  const handleSaved = useCallback((saved: AiPromptTemplate) => {
    setTemplates((prev) => {
      const idx = prev.findIndex((t) => t.id === saved.id);
      if (idx >= 0) {
        const next = [...prev];
        next[idx] = saved;
        return next;
      }
      return [saved, ...prev];
    });
  }, []);

  const handleDeleteConfirm = useCallback(async () => {
    if (!deleteTarget) return;
    const target = deleteTarget;
    setDeleteTarget(null);
    setDeleting(true);
    try {
      await aiPromptTemplateApi.remove(target.id);
      setTemplates((prev) => prev.filter((t) => t.id !== target.id));
      pushToast('Template deleted', 'success');
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : 'Delete failed',
        'error',
      );
    } finally {
      setDeleting(false);
    }
  }, [deleteTarget, pushToast]);

  const columns: GridColDef<AiPromptTemplate>[] = [
    {
      field: 'name',
      headerName: 'Name',
      flex: 2,
      minWidth: 160,
    },
    {
      field: 'user_id',
      headerName: 'Scope',
      width: 130,
      renderCell: (params) => (
        <Chip
          label={params.row.user_id === null ? 'Organisation' : 'My template'}
          size="small"
          color={params.row.user_id === null ? 'primary' : 'default'}
          variant="outlined"
        />
      ),
    },
    {
      field: 'updated_at',
      headerName: 'Updated',
      flex: 1,
      minWidth: 120,
      renderCell: (params) => (
        <Typography variant="body2" sx={{
          color: "text.secondary"
        }}>
          {relTime(params.row.updated_at)}
        </Typography>
      ),
    },
    {
      field: 'actions',
      headerName: 'Actions',
      width: 100,
      sortable: false,
      filterable: false,
      renderCell: (params) => (
        <Box sx={{ display: 'flex', gap: 0.5 }}>
          <Tooltip title="Edit template">
            <IconButton
              size="small"
              onClick={() => {
                setEditing(params.row);
                setDialogOpen(true);
              }}
              aria-label={`Edit template ${params.row.name}`}
            >
              <EditIcon fontSize="small" />
            </IconButton>
          </Tooltip>
          <Tooltip title="Delete template">
            <IconButton
              size="small"
              color="error"
              onClick={() => setDeleteTarget(params.row)}
              aria-label={`Delete template ${params.row.name}`}
              disabled={deleting}
            >
              <DeleteIcon fontSize="small" />
            </IconButton>
          </Tooltip>
        </Box>
      ),
    },
  ];

  return (
    <Box>
      {/* Toolbar */}
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
        <Typography variant="h6">Prompt templates</Typography>
        <Button
          variant="contained"
          size="small"
          startIcon={<AddIcon />}
          onClick={() => {
            setEditing(null);
            setDialogOpen(true);
          }}
          aria-label="New template"
        >
          New template
        </Button>
      </Box>

      {loadError && (
        <Alert severity="error" sx={{ mb: 2 }} onClose={() => setLoadError(null)}>
          {loadError}
        </Alert>
      )}

      <DataGrid
        rows={templates}
        columns={columns}
        loading={loading}
        autoHeight
        pageSizeOptions={[10, 25, 50]}
        initialState={{
          pagination: { paginationModel: { pageSize: 10 } },
        }}
        disableRowSelectionOnClick
        sx={{ border: 1, borderColor: 'divider' }}
      />

      {/* Create / Edit dialog */}
      <TemplateDialog
        open={dialogOpen}
        editing={editing}
        userRole={userRole}
        onClose={() => {
          setDialogOpen(false);
          setEditing(null);
        }}
        onSaved={handleSaved}
      />

      {/* Delete confirm dialog */}
      <DeleteDialog
        open={deleteTarget !== null}
        templateName={deleteTarget?.name ?? ''}
        onConfirm={() => void handleDeleteConfirm()}
        onClose={() => setDeleteTarget(null)}
      />
    </Box>
  );
};
