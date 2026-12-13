// CompliancePanel
//
// Small Card that lets the operator download a compliance evidence report or
// view its JSON summary.  The HTML download is self-contained and suitable for
// browser print-to-PDF.  The JSON view lets the operator sanity-check counts
// before archiving.

import React, { useState } from 'react';
import {
  Box,
  Button,
  Card,
  CardContent,
  Collapse,
  Stack,
  TextField,
  Typography,
} from '@mui/material';
import { complianceApi } from '../services/api';
import { useToast } from '../hooks/useToast';
import type { ComplianceReportJson } from '../types';

export const CompliancePanel: React.FC = () => {
  const [days, setDays] = useState<string>('');
  const [htmlLoading, setHtmlLoading] = useState(false);
  const [jsonLoading, setJsonLoading] = useState(false);
  const [jsonResult, setJsonResult] = useState<ComplianceReportJson | null>(null);
  const [jsonOpen, setJsonOpen] = useState(false);
  const pushToast = useToast();

  const parsedDays = days.trim() !== '' ? parseInt(days, 10) : undefined;

  const handleDownloadHtml = async () => {
    setHtmlLoading(true);
    try {
      const blob = await complianceApi.downloadHtml(parsedDays);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `compliance-${new Date().toISOString().slice(0, 10)}.html`;
      a.click();
      URL.revokeObjectURL(url);
      pushToast('Compliance report downloaded', 'success');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Download failed';
      pushToast(`Download failed: ${msg}`, 'error');
    } finally {
      setHtmlLoading(false);
    }
  };

  const handleViewJson = async () => {
    setJsonLoading(true);
    try {
      const result = await complianceApi.json(parsedDays);
      setJsonResult(result);
      setJsonOpen(true);
      pushToast('Compliance JSON loaded', 'success');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Request failed';
      pushToast(`JSON report failed: ${msg}`, 'error');
    } finally {
      setJsonLoading(false);
    }
  };

  return (
    <Card variant="outlined" data-testid="compliance-panel">
      <CardContent>
        <Typography variant="subtitle2" gutterBottom>
          Compliance evidence report
        </Typography>
        <Typography
          variant="body2"
          sx={{
            color: "text.secondary",
            mb: 2
          }}>
          Generate an HTML evidence report (license + retention + RBAC snapshot +
          audit-log slice). The HTML is suitable for browser print-to-PDF. Window
          defaults to the org&apos;s compliance mode look-back (HIPAA 30d / SOX 90d /
          PCI 365d).
        </Typography>

        <Stack
          direction="row"
          spacing={1}
          useFlexGap
          sx={{
            alignItems: "flex-end",
            flexWrap: "wrap"
          }}>
          <TextField
            label="Days override"
            type="number"
            size="small"
            value={days}
            onChange={(e) => setDays(e.target.value)}
            placeholder="Use mode default"
            sx={{ width: 180 }}
            slotProps={{
              htmlInput: { min: 1, max: 3650 }
            }}
          />
          <Button
            variant="contained"
            size="small"
            onClick={handleDownloadHtml}
            disabled={htmlLoading}
          >
            {htmlLoading ? 'Downloading...' : 'Download HTML'}
          </Button>
          <Button
            variant="outlined"
            size="small"
            onClick={handleViewJson}
            disabled={jsonLoading}
          >
            {jsonLoading ? 'Loading...' : 'View JSON'}
          </Button>
        </Stack>

        <Collapse in={jsonOpen && jsonResult !== null}>
          {jsonResult !== null && (
            <Box sx={{
              mt: 2
            }}>
              <Stack
                direction="row"
                sx={{
                  justifyContent: "space-between",
                  alignItems: "center",
                  mb: 0.5
                }}>
                <Typography variant="caption" sx={{
                  color: "text.secondary"
                }}>
                  JSON preview (generated {jsonResult.generated_at})
                </Typography>
                <Button size="small" onClick={() => setJsonOpen(false)}>
                  Close
                </Button>
              </Stack>
              <Box
                component="pre"
                sx={{
                  bgcolor: 'action.hover',
                  borderRadius: 1,
                  p: 1.5,
                  overflow: 'auto',
                  maxHeight: 400,
                  fontSize: '0.75rem',
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-word',
                }}
              >
                {JSON.stringify(jsonResult, null, 2)}
              </Box>
            </Box>
          )}
        </Collapse>
      </CardContent>
    </Card>
  );
};
