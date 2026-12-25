// LegalGate - Full-screen acceptance blocker for pending legal documents.
//
// Mounts in App.tsx after successful login. On every
// mount + every 30s poll, calls GET /me/legal/pending. If any docs are
// pending, renders a fullscreen dialog with each doc body, a per-doc
// "I have read and agree" checkbox, and a single "Accept all and continue"
// action. Records each acceptance via POST /me/legal/accept.
//
// Design:
//   - No dismiss / no close button. This is the EULA + Privacy Policy
//     gate; blocking is the point.
//   - Escape key + backdrop click disabled (disableEscapeKeyDown +
//     onClose={() => {}}).
//   - Each doc gets its own scrollable panel. Only when EVERY doc is checked
//     is the "Accept all" button enabled.
//   - On accept: hits /me/legal/accept once per pending doc, then re-fetches
//     to confirm the list is empty and unmounts.
//   - Failure of any single acceptance shows an inline error banner and
//     leaves the dialog open (so the user can retry).

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Checkbox,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  Paper,
  Stack,
  Typography,
} from '@mui/material';
import { legalApi } from '../services/api';
import { FONT } from '../theme/tokens';
import type { LegalDocument, LegalDocumentSummary } from '../types';

const POLL_INTERVAL_MS = 30_000;

interface LegalGateProps {
  /** Signal that the caller is authenticated. Gate stays dormant otherwise. */
  authenticated: boolean;
}

// Minimal markdown renderer: split on blank lines and preserve line breaks.
// The full-featured Marked renderer lives in LegalDocs.tsx; here we keep the
// bundle small.
function renderBody(body: string | null | undefined): React.ReactNode {
  if (!body) {
    return (
      <Typography variant="body2" sx={{
        color: "text.secondary"
      }}>(This document has no content. Contact your administrator.)
              </Typography>
    );
  }
  const paragraphs = body.split(/\n{2,}/);
  return (
    <>
      {paragraphs.map((para, i) => (
        <Typography
          key={i}
          variant="body2"
          component="p"
          sx={{ mb: 1.5, whiteSpace: 'pre-wrap', fontFamily: 'inherit' }}
        >
          {para.trim()}
        </Typography>
      ))}
    </>
  );
}

export const LegalGate: React.FC<LegalGateProps> = ({ authenticated }) => {
  const [pending, setPending] = useState<LegalDocumentSummary[] | null>(null);
  const [bodies, setBodies] = useState<Record<number, string>>({});
  const [checked, setChecked] = useState<Record<number, boolean>>({});
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadPending = useCallback(async () => {
    if (!authenticated) {
      setPending(null);
      return;
    }
    try {
      const list = await legalApi.pending();
      setPending(list);
      // Fetch full body for each pending doc (list only returns summaries).
      const bodyMap: Record<number, string> = {};
      await Promise.all(
        list.map(async (doc) => {
          try {
            const full: LegalDocument = await legalApi.get(doc.slug);
            bodyMap[doc.id] = full.body_md ?? '';
          } catch {
            bodyMap[doc.id] = '';
          }
        })
      );
      setBodies(bodyMap);
    } catch {
      // 401 -> the caller will re-auth. Treat as no gate needed.
      setPending([]);
    }
  }, [authenticated]);

  useEffect(() => {
    loadPending();
    if (!authenticated) return undefined;
    const timer = window.setInterval(loadPending, POLL_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [authenticated, loadPending]);

  const allChecked = useMemo(() => {
    if (!pending || pending.length === 0) return false;
    return pending.every((doc) => checked[doc.id] === true);
  }, [pending, checked]);

  const handleToggle = (docId: number) => {
    setChecked((prev) => ({ ...prev, [docId]: !prev[docId] }));
  };

  const handleAcceptAll = async () => {
    if (!pending || pending.length === 0) return;
    setSubmitting(true);
    setError(null);
    try {
      // Record acceptance sequentially so a mid-list failure surfaces the
      // exact document that failed instead of a Promise.all rejection.
      for (const doc of pending) {
        // eslint-disable-next-line no-await-in-loop
        await legalApi.accept(doc.id, doc.version);
      }
      // Confirm the pending list is now empty.
      await loadPending();
    } catch (err: unknown) {
      const msg =
        err instanceof Error ? err.message : 'Could not record your acceptance.';
      setError(msg + ' Please try again, or contact your administrator.');
    } finally {
      setSubmitting(false);
    }
  };

  const open = authenticated && pending !== null && pending.length > 0;

  if (!open) return null;

  return (
    <Dialog
      open={open}
      onClose={() => {
        /* deliberately no-op: acceptance is required. This also blocks the
           Escape key (disableEscapeKeyDown was removed in MUI v9); a no-op
           onClose keeps the dialog open on any close attempt. */
      }}
      fullWidth
      maxWidth="md"
      aria-labelledby="legal-gate-title"
      data-testid="legal-gate"
    >
      <DialogTitle id="legal-gate-title">
        Please review and accept the following before continuing
      </DialogTitle>
      <DialogContent dividers>
        <Typography
          variant="body2"
          sx={{
            color: "text.secondary",
            mb: 2
          }}>
          These documents govern your use of NETMapper. You cannot continue until you have read and agreed to
          each one.
        </Typography>
        {error && (
          <Alert severity="error" sx={{ mb: 2 }}>
            {error}
          </Alert>
        )}
        <Stack spacing={3} data-testid="legal-gate-docs">
          {pending!.map((doc) => (
            <Paper
              key={doc.id}
              variant="outlined"
              sx={{ p: 2 }}
              data-testid={`legal-gate-doc-${doc.slug}`}
            >
              <Typography variant="h6" gutterBottom>
                {doc.title}{' '}
                <Typography
                  component="span"
                  variant="caption"
                  sx={{
                    color: "text.secondary"
                  }}
                >
                  v{doc.version}
                </Typography>
              </Typography>
              <Box
                sx={{
                  maxHeight: 260,
                  overflowY: 'auto',
                  p: 1,
                  bgcolor: 'action.hover',
                  borderRadius: 1,
                  fontFamily: FONT.mono,
                  fontSize: '0.85rem',
                  lineHeight: 1.55,
                }}
                data-testid={`legal-gate-body-${doc.slug}`}
              >
                {renderBody(bodies[doc.id])}
              </Box>
              <FormControlLabel
                sx={{ mt: 1 }}
                control={
                  <Checkbox
                    checked={checked[doc.id] === true}
                    onChange={() => handleToggle(doc.id)}
                    data-testid={`legal-gate-checkbox-${doc.slug}`}
                  />
                }
                label={`I have read and agree to the ${doc.title} (v${doc.version}).`}
              />
            </Paper>
          ))}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button
          onClick={handleAcceptAll}
          variant="contained"
          disabled={!allChecked || submitting}
          data-testid="legal-gate-accept-btn"
        >
          {submitting ? (
            <CircularProgress size={20} />
          ) : (
            'Accept all and continue'
          )}
        </Button>
      </DialogActions>
    </Dialog>
  );
};
