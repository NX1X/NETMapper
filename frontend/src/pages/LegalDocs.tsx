// LegalDocs page - shows legal documents.
// Hash route: #/legal
//
// Regular users: list of documents, expandable to see body.
// Admins: same + acceptances tab + create/edit document dialogs.

import React, { useCallback, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Collapse,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  IconButton,
  Paper,
  Stack,
  Tab,
  Tabs,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  Add as AddIcon,
  Edit as EditIcon,
  ExpandLess as ExpandLessIcon,
  ExpandMore as ExpandMoreIcon,
  Refresh as RefreshIcon,
} from '@mui/icons-material';
import { DataGrid, type GridColDef } from '@mui/x-data-grid';
import { legalApi, ApiError } from '../services/api';
import { MONO_CLASS } from '../theme/tokens';
import { usePolling } from '../hooks/usePolling';
import { useToast } from '../hooks/useToast';
import { RelativeDate } from '../components/RelativeDate';
import { EmptyState } from '../components/EmptyState';
import type { LegalDocumentSummary, LegalDocument, LegalAcceptanceRecord } from '../types';

interface LegalDocsProps {
  userRole?: string;
}

// ---- Simple in-place body renderer (no markdown dep) ----
function renderBodyMd(body: string | null | undefined): React.ReactNode {
  if (!body) return (
    <Typography variant="body2" sx={{
      color: "text.secondary"
    }}>No content.</Typography>
  );
  const paragraphs = body.split(/\n{2,}/);
  return (
    <>
      {paragraphs.map((para, i) => (
        <Typography
          key={i}
          variant="body2"
          component="p"
          sx={{ mb: 1, whiteSpace: 'pre-wrap', fontFamily: 'inherit' }}
        >
          {para.trim()}
        </Typography>
      ))}
    </>
  );
}

// ---- Edit document dialog ----
interface EditDocDialogProps {
  doc: LegalDocumentSummary;
  onClose: () => void;
  onSaved: () => void;
}

const EditDocDialog: React.FC<EditDocDialogProps> = ({ doc, onClose, onSaved }) => {
  const [version, setVersion] = useState(doc.version);
  const [bodyMd, setBodyMd] = useState('');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const pushToast = useToast();

  const loadBody = useCallback(async () => {
    try {
      const full = await legalApi.get(doc.slug);
      setBodyMd(full.body_md ?? '');
    } catch {
      setBodyMd('');
    } finally {
      setLoading(false);
    }
  }, [doc.slug]);

  // Load on first mount.
  React.useEffect(() => { loadBody(); }, [loadBody]);

  const handleSave = async () => {
    setSaving(true);
    try {
      await legalApi.updateDocument(doc.id, { body_md: bodyMd, version });
      pushToast('Document updated. All users must re-accept at next login.', 'success');
      onSaved();
      onClose();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Update failed', 'error');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open maxWidth="md" fullWidth onClose={onClose} aria-labelledby="edit-doc-title">
      <DialogTitle id="edit-doc-title">Edit: {doc.title}</DialogTitle>
      <DialogContent>
        {loading ? (
          <Box
            sx={{
              display: "flex",
              justifyContent: "center",
              p: 2
            }}><CircularProgress /></Box>
        ) : (
          <Stack spacing={2} sx={{ mt: 1 }}>
            <Alert severity="warning" sx={{ mb: 1 }}>
              Bumping the version will require all users to re-accept this document before their next session.
            </Alert>
            <TextField
              label="New version"
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              size="small"
              sx={{ maxWidth: 200 }}
            />
            <TextField
              label="Body (markdown / plain text)"
              multiline
              minRows={12}
              fullWidth
              value={bodyMd}
              onChange={(e) => setBodyMd(e.target.value)}
            />
          </Stack>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} disabled={saving}>Cancel</Button>
        <Button
          variant="contained"
          onClick={handleSave}
          disabled={saving || loading || !version.trim()}
          startIcon={saving ? <CircularProgress size={16} color="inherit" /> : undefined}
        >
          {saving ? 'Saving...' : 'Save & publish'}
        </Button>
      </DialogActions>
    </Dialog>
  );
};

// ---- Create document dialog ----
interface CreateDocDialogProps {
  onClose: () => void;
  onCreated: () => void;
}

const CreateDocDialog: React.FC<CreateDocDialogProps> = ({ onClose, onCreated }) => {
  const [slug, setSlug] = useState('');
  const [title, setTitle] = useState('');
  const [version, setVersion] = useState('1.0');
  const [bodyMd, setBodyMd] = useState('');
  const [saving, setSaving] = useState(false);
  const pushToast = useToast();

  const handleCreate = async () => {
    setSaving(true);
    try {
      await legalApi.createDocument({ slug: slug.trim(), title: title.trim(), body_md: bodyMd, version: version.trim() });
      pushToast('Document created.', 'success');
      onCreated();
      onClose();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        pushToast('A document with this slug already exists.', 'error');
      } else {
        pushToast(err instanceof Error ? err.message : 'Create failed', 'error');
      }
    } finally {
      setSaving(false);
    }
  };

  const valid = slug.trim() && title.trim() && version.trim();

  return (
    <Dialog open maxWidth="md" fullWidth onClose={onClose} aria-labelledby="create-doc-title">
      <DialogTitle id="create-doc-title">New legal document</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <TextField label="Slug (URL-safe, unique)" value={slug} onChange={(e) => setSlug(e.target.value)} size="small" />
          <TextField label="Title" value={title} onChange={(e) => setTitle(e.target.value)} size="small" />
          <TextField label="Version" value={version} onChange={(e) => setVersion(e.target.value)} size="small" sx={{ maxWidth: 200 }} />
          <TextField
            label="Body (markdown / plain text)"
            multiline
            minRows={10}
            fullWidth
            value={bodyMd}
            onChange={(e) => setBodyMd(e.target.value)}
          />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} disabled={saving}>Cancel</Button>
        <Button
          variant="contained"
          onClick={handleCreate}
          disabled={saving || !valid}
          startIcon={saving ? <CircularProgress size={16} color="inherit" /> : undefined}
        >
          {saving ? 'Creating...' : 'Create'}
        </Button>
      </DialogActions>
    </Dialog>
  );
};

// ---- Document row (expandable) ----
interface DocRowProps {
  doc: LegalDocumentSummary;
  isAdmin: boolean;
  onEdit: (doc: LegalDocumentSummary) => void;
}

const DocRow: React.FC<DocRowProps> = ({ doc, isAdmin, onEdit }) => {
  const [expanded, setExpanded] = useState(false);
  const [full, setFull] = useState<LegalDocument | null>(null);
  const [loading, setLoading] = useState(false);

  const handleExpand = async () => {
    if (!expanded && !full) {
      setLoading(true);
      try {
        const f = await legalApi.get(doc.slug);
        setFull(f);
      } catch {
        // non-fatal
      } finally {
        setLoading(false);
      }
    }
    setExpanded((prev) => !prev);
  };

  return (
    <Box sx={{ mb: 1, border: '1px solid', borderColor: 'divider', borderRadius: 1 }}>
      <Box
        onClick={handleExpand}
        sx={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          px: 2,
          py: 1,
          cursor: 'pointer',
          '&:hover': { bgcolor: 'action.hover' }
        }}>
        <Box
          sx={{
            display: "flex",
            alignItems: "center",
            gap: 1
          }}>
          <Typography variant="subtitle1" sx={{
            fontWeight: 600
          }}>
            {doc.title}
          </Typography>
          <Chip label={`v${doc.version}`} size="small" variant="outlined" />
        </Box>
        <Box
          sx={{
            display: "flex",
            alignItems: "center",
            gap: 1
          }}>
          {isAdmin && (
            <Tooltip title="Edit document">
              <IconButton
                size="small"
                onClick={(e) => { e.stopPropagation(); onEdit(doc); }}
                aria-label={`Edit ${doc.title}`}
              >
                <EditIcon fontSize="small" />
              </IconButton>
            </Tooltip>
          )}
          {expanded ? <ExpandLessIcon /> : <ExpandMoreIcon />}
        </Box>
      </Box>
      <Collapse in={expanded}>
        <Divider />
        <Box sx={{ px: 2, py: 1.5, maxHeight: 400, overflow: 'auto' }}>
          {loading ? (
            <Box
              sx={{
                display: "flex",
                justifyContent: "center",
                p: 2
              }}><CircularProgress size={24} /></Box>
          ) : (
            renderBodyMd(full?.body_md)
          )}
        </Box>
      </Collapse>
    </Box>
  );
};

// ---- Acceptances tab (admin) ----
const acceptanceColumns: GridColDef[] = [
  { field: 'id', headerName: 'ID', width: 70 },
  { field: 'user_id', headerName: 'User ID', width: 90 },
  { field: 'document_id', headerName: 'Doc ID', width: 90 },
  { field: 'document_version', headerName: 'Version', width: 100 },
  {
    field: 'accepted_at',
    headerName: 'Accepted at',
    width: 180,
    renderCell: (params) => <RelativeDate value={params.value as string} />,
  },
  { field: 'accepted_ip', headerName: 'IP', width: 160, cellClassName: MONO_CLASS, valueGetter: (v) => v ?? '-' },
];

// ---- Main page ----
const LegalDocs: React.FC<LegalDocsProps> = ({ userRole }) => {
  const isAdmin = userRole === 'admin';
  const pushToast = useToast();
  const [tabValue, setTabValue] = useState(0);
  const [editDoc, setEditDoc] = useState<LegalDocumentSummary | null>(null);
  const [createOpen, setCreateOpen] = useState(false);

  const fetchDocs = useCallback(() => legalApi.list(), []);
  const fetchAcceptances = useCallback(() => legalApi.acceptances(), []);

  const { data: docs, loading: docsLoading, error: docsError, refetch: refetchDocs } =
    usePolling<LegalDocumentSummary[]>(fetchDocs, { interval: 0 });

  const { data: acceptances, loading: acceptancesLoading, refetch: refetchAcceptances } =
    usePolling<LegalAcceptanceRecord[]>(fetchAcceptances, {
      interval: 0,
      enabled: isAdmin,
    });

  const handleDocSaved = () => {
    refetchDocs();
    if (isAdmin) refetchAcceptances();
  };

  const handleDocCreated = () => {
    refetchDocs();
  };

  return (
    <Box>
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          mb: 3,
          flexWrap: "wrap",
          gap: 2
        }}>
        <Typography variant="h4" component="h1">
          Legal Documents
        </Typography>
        <Box
          sx={{
            display: "flex",
            gap: 1
          }}>
          <Tooltip title="Reload documents">
            <IconButton onClick={refetchDocs} aria-label="Refresh documents">
              <RefreshIcon />
            </IconButton>
          </Tooltip>
          {isAdmin && (
            <Button
              variant="contained"
              startIcon={<AddIcon />}
              onClick={() => setCreateOpen(true)}
            >
              New document
            </Button>
          )}
        </Box>
      </Box>
      {isAdmin ? (
        <>
          <Tabs
            value={tabValue}
            onChange={(_, v) => setTabValue(v)}
            sx={{ borderBottom: 1, borderColor: 'divider', mb: 2 }}
          >
            <Tab label="Documents" />
            <Tab label="Acceptances" />
          </Tabs>
          {tabValue === 0 && (
            <DocumentsTab
              docs={docs}
              loading={docsLoading}
              error={docsError}
              isAdmin={isAdmin}
              onEdit={setEditDoc}
              pushToast={pushToast}
            />
          )}
          {tabValue === 1 && (
            <Paper sx={{ p: 2 }}>
              {acceptancesLoading && (!acceptances || acceptances.length === 0) ? (
                <Box
                  sx={{
                    display: "flex",
                    justifyContent: "center",
                    p: 2
                  }}><CircularProgress /></Box>
              ) : (
                <Box sx={{ height: 500 }}>
                  <DataGrid
                    rows={acceptances ?? []}
                    columns={acceptanceColumns}
                    initialState={{
                      pagination: { paginationModel: { pageSize: 25 } },
                      sorting: { sortModel: [{ field: 'accepted_at', sort: 'desc' }] },
                    }}
                    pageSizeOptions={[25, 50, 100]}
                    disableRowSelectionOnClick
                    density="compact"
                    slots={{
                      noRowsOverlay: () => (
                        <EmptyState title="No acceptances recorded" />
                      ),
                    }}
                  />
                </Box>
              )}
            </Paper>
          )}
        </>
      ) : (
        <DocumentsTab
          docs={docs}
          loading={docsLoading}
          error={docsError}
          isAdmin={isAdmin}
          onEdit={setEditDoc}
          pushToast={pushToast}
        />
      )}
      {editDoc && (
        <EditDocDialog
          doc={editDoc}
          onClose={() => setEditDoc(null)}
          onSaved={handleDocSaved}
        />
      )}
      {createOpen && (
        <CreateDocDialog
          onClose={() => setCreateOpen(false)}
          onCreated={handleDocCreated}
        />
      )}
    </Box>
  );
};

interface DocumentsTabProps {
  docs: LegalDocumentSummary[] | null;
  loading: boolean;
  error: Error | null;
  isAdmin: boolean;
  onEdit: (doc: LegalDocumentSummary) => void;
  pushToast: (msg: string, severity?: 'success' | 'info' | 'warning' | 'error') => void;
}

const DocumentsTab: React.FC<DocumentsTabProps> = ({ docs, loading, error, isAdmin, onEdit }) => {
  if (loading && !docs) {
    return (
      <Box
        sx={{
          display: "flex",
          justifyContent: "center",
          p: 4
        }}><CircularProgress /></Box>
    );
  }
  if (error) {
    return <Alert severity="error">Failed to load documents: {error.message}</Alert>;
  }
  if (!docs || docs.length === 0) {
    return <EmptyState title="No legal documents" description="No active legal documents have been published." />;
  }
  return (
    <Stack spacing={0}>
      {docs.map((doc) => (
        <DocRow key={doc.id} doc={doc} isAdmin={isAdmin} onEdit={onEdit} />
      ))}
    </Stack>
  );
};

export default LegalDocs;
