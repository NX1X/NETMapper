// AboutDialog - modal showing the NETMapper version, license and source
// link. Extensions can add sections (see src/extensions).

import React from 'react';
import {
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  Link,
  Paper,
  Typography,
} from '@mui/material';
import { useExtensions } from '../extensions';
import { RelatedProjects } from './RelatedProjects';
import { BrandMark } from './BrandMark';

// ---------------------------------------------------------------------------
// Component
// ---------------------------------------------------------------------------

export interface AboutDialogProps {
  open: boolean;
  onClose: () => void;
  onNavigate?: (page: string) => void;
}

export const AboutDialog: React.FC<AboutDialogProps> = ({
  open,
  onClose,
  onNavigate,
}) => {
  const { aboutDialogSections } = useExtensions();
  return (
    <Dialog
      open={open}
      onClose={onClose}
      maxWidth="xs"
      fullWidth
      aria-labelledby="about-dialog-title"
    >
      <DialogTitle id="about-dialog-title">
        <Box
          sx={{
            display: "flex",
            alignItems: "center",
            gap: 1.5
          }}>
          <BrandMark size={32} data-testid="about-dialog-logo" />
          <Typography variant="h6" component="span">
            About NETMapper
          </Typography>
        </Box>
      </DialogTitle>
      <DialogContent dividers>
        <Typography variant="body2" gutterBottom sx={{
          color: "text.secondary"
        }}>
          Network discovery and inventory platform.
        </Typography>

        <Paper variant="outlined" sx={{ p: 2, mt: 2 }}>
          {/* Version */}
          <Typography
            variant="caption"
            sx={{
              color: "text.secondary",
              display: "block"
            }}>
            Version
          </Typography>
          <Typography variant="body2" gutterBottom>
            v0.1.0 - pre-stable
          </Typography>

          <Divider sx={{ my: 1.5 }} />

          <Typography
            variant="caption"
            sx={{
              color: "text.secondary",
              display: "block"
            }}>
            License
          </Typography>
          <Typography variant="body2" sx={{ mt: 0.5, mb: 1 }} data-testid="about-license-name">
            AGPL-3.0-only
          </Typography>

          {/* Sections of enabled extensions. */}
          {aboutDialogSections.map((Section, i) => (
            <Section key={i} close={onClose} navigate={onNavigate} />
          ))}

          <Divider sx={{ my: 1.5 }} />

          {/* Source link */}
          <Typography
            variant="caption"
            sx={{
              color: "text.secondary",
              display: "block"
            }}>
            Source
          </Typography>
          <Link
            href="https://github.com/NX1X/NETMapper"
            target="_blank"
            rel="noopener noreferrer"
            variant="body2"
          >
            github.com/NX1X/NETMapper
          </Link>

          <Divider sx={{ my: 1.5 }} />

          <RelatedProjects />
        </Paper>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} variant="contained" size="small">
          Close
        </Button>
      </DialogActions>
    </Dialog>
  );
};
