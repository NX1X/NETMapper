// LegalAcceptanceModal - non-dismissable modal for accepting pending legal docs.
// The user must check all document checkboxes before the Accept button enables.
// Shows each document's body_md in a scrollable box (no markdown dep - rendered
// as pre-formatted text with paragraph splitting on double-newline).

import React, { useEffect, useState, useCallback } from 'react';
import {
  Box,
  Button,
  Checkbox,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  FormControlLabel,
  Tab,
  Tabs,
  Typography,
} from '@mui/material';
import { legalApi } from '../services/api';
import type { LegalDocumentSummary, LegalDocument } from '../types';

interface LegalAcceptanceModalProps {
  open: boolean;
  onAccepted: () => void;
}

interface DocState {
  summary: LegalDocumentSummary;
  full: LegalDocument | null;
  loading: boolean;
  checked: boolean;
}

function renderBodyMd(body: string | null | undefined): React.ReactNode {
  if (!body) return (
    <Typography variant="body2" sx={{
      color: "text.secondary"
    }}>No content available.</Typography>
  );
  // Split on double newline to create paragraphs. Preserve single newlines within.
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

export const LegalAcceptanceModal: React.FC<LegalAcceptanceModalProps> = ({
  open,
  onAccepted,
}) => {
  const [docs, setDocs] = useState<DocState[]>([]);
  const [activeTab, setActiveTab] = useState(0);
  const [accepting, setAccepting] = useState(false);
  const [pending, setPending] = useState<LegalDocumentSummary[]>([]);
  const [loadingPending, setLoadingPending] = useState(true);

  const loadPending = useCallback(async () => {
    if (!open) return;
    setLoadingPending(true);
    try {
      const pendingDocs = await legalApi.pending();
      setPending(pendingDocs);
      setDocs(
        pendingDocs.map((s) => ({ summary: s, full: null, loading: false, checked: false }))
      );
      setActiveTab(0);
    } catch {
      // Non-fatal - if we can't load pending docs, don't block the user.
      onAccepted();
    } finally {
      setLoadingPending(false);
    }
  }, [open, onAccepted]);

  useEffect(() => {
    loadPending();
  }, [loadPending]);

  // Load the full document body when a tab is activated.
  const loadDocBody = useCallback(async (idx: number) => {
    const doc = docs[idx];
    if (!doc || doc.full || doc.loading) return;
    setDocs((prev) =>
      prev.map((d, i) => (i === idx ? { ...d, loading: true } : d))
    );
    try {
      const full = await legalApi.get(doc.summary.slug);
      setDocs((prev) =>
        prev.map((d, i) => (i === idx ? { ...d, full, loading: false } : d))
      );
    } catch {
      setDocs((prev) =>
        prev.map((d, i) => (i === idx ? { ...d, loading: false } : d))
      );
    }
  }, [docs]);

  useEffect(() => {
    if (docs.length > 0) {
      loadDocBody(activeTab);
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeTab, docs.length]);

  const handleTabChange = (_: React.SyntheticEvent, newVal: number) => {
    setActiveTab(newVal);
  };

  const handleCheck = (idx: number, checked: boolean) => {
    setDocs((prev) => prev.map((d, i) => (i === idx ? { ...d, checked } : d)));
  };

  const allChecked = docs.length > 0 && docs.every((d) => d.checked);

  const handleAccept = async () => {
    setAccepting(true);
    try {
      for (const doc of docs) {
        await legalApi.accept(doc.summary.id, doc.summary.version);
      }
      onAccepted();
    } catch (err) {
      // Non-fatal: log to console; acceptance stored server-side per-doc.
      console.error('Legal acceptance error:', err);
    } finally {
      setAccepting(false);
    }
  };

  // If no pending docs loaded, close quietly.
  if (!loadingPending && pending.length === 0) return null;

  return (
    <Dialog
      open={open}
      maxWidth="md"
      fullWidth
      aria-labelledby="legal-acceptance-title"
      // Prevent backdrop + Escape close - a no-op onClose keeps the dialog
      // open on any close attempt (disableEscapeKeyDown was removed in MUI v9).
      onClose={() => {/* non-dismissable */}}
    >
      <DialogTitle id="legal-acceptance-title">
        Please review and accept the following documents
      </DialogTitle>
      <DialogContent dividers sx={{ p: 0, minHeight: 400 }}>
        {loadingPending ? (
          <Box
            sx={{
              display: "flex",
              justifyContent: "center",
              alignItems: "center",
              p: 4
            }}>
            <CircularProgress />
          </Box>
        ) : (
          <>
            {docs.length > 1 && (
              <Tabs
                value={activeTab}
                onChange={handleTabChange}
                variant="scrollable"
                scrollButtons="auto"
                sx={{ borderBottom: 1, borderColor: 'divider', px: 2 }}
              >
                {docs.map((d, i) => (
                  <Tab
                    key={d.summary.id}
                    label={`${i + 1}. ${d.summary.title}`}
                    id={`legal-tab-${i}`}
                    aria-controls={`legal-tabpanel-${i}`}
                  />
                ))}
              </Tabs>
            )}
            {docs.map((doc, i) => (
              <Box
                key={doc.summary.id}
                role="tabpanel"
                hidden={activeTab !== i}
                id={`legal-tabpanel-${i}`}
                aria-labelledby={`legal-tab-${i}`}
                sx={{ p: 2 }}
              >
                {activeTab === i && (
                  <>
                    <Typography variant="subtitle1" gutterBottom sx={{
                      fontWeight: 700
                    }}>
                      {doc.summary.title}
                      <Typography
                        component="span"
                        variant="caption"
                        sx={{
                          color: "text.secondary",
                          ml: 1
                        }}>
                        v{doc.summary.version}
                      </Typography>
                    </Typography>
                    <Divider sx={{ mb: 1.5 }} />
                    <Box
                      sx={{
                        maxHeight: 340,
                        overflow: 'auto',
                        bgcolor: 'action.hover',
                        borderRadius: 1,
                        p: 1.5,
                        mb: 2,
                      }}
                    >
                      {doc.loading ? (
                        <Box
                          sx={{
                            display: "flex",
                            justifyContent: "center",
                            p: 2
                          }}>
                          <CircularProgress size={24} />
                        </Box>
                      ) : (
                        renderBodyMd(doc.full?.body_md)
                      )}
                    </Box>
                    <FormControlLabel
                      control={
                        <Checkbox
                          checked={doc.checked}
                          onChange={(e) => handleCheck(i, e.target.checked)}
                          slotProps={{
                            input: {
                              'aria-label': `I agree to ${doc.summary.title} v${doc.summary.version}`,
                            }
                          }}
                        />
                      }
                      label={
                        <Typography variant="body2">
                          I have read and agree to the{' '}
                          <strong>{doc.summary.title}</strong> v{doc.summary.version}
                        </Typography>
                      }
                    />
                  </>
                )}
              </Box>
            ))}
          </>
        )}
      </DialogContent>
      <DialogActions>
        <Button
          variant="contained"
          onClick={handleAccept}
          disabled={!allChecked || accepting}
          startIcon={accepting ? <CircularProgress size={16} color="inherit" /> : undefined}
        >
          {accepting ? 'Accepting...' : 'Accept all'}
        </Button>
      </DialogActions>
    </Dialog>
  );
};
