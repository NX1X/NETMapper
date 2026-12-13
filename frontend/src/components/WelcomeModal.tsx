// WelcomeModal - Onboarding dialog shown on first login when welcome_seen=false.
//
// Endpoints consumed:
//   GET  /me/welcome-status  -> {welcome_seen: boolean}  (called from App.tsx)
//   POST /me/welcome-seen    -> 204  (called by "Don't show again" button)
//
// The modal is a single scrollable dialog with a product intro and 3 numbered
// next-steps. All steps are visible at once so the user can skim and dismiss.
//
// Security note: no user-supplied content is rendered as HTML. All strings
// are static or from trusted config constants.

import React, { useState } from 'react';
import {
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  Link,
  Typography,
} from '@mui/material';
import RouterIcon from '@mui/icons-material/Router';
import TrackChangesIcon from '@mui/icons-material/TrackChanges';
import AccountTreeIcon from '@mui/icons-material/AccountTree';
import InfoOutlinedIcon from '@mui/icons-material/InfoOutlined';
import { welcomeApi } from '../services/api';

export interface WelcomeModalProps {
  open: boolean;
  onClose: () => void;
  onNavigate?: (page: string) => void;
}

export const WelcomeModal: React.FC<WelcomeModalProps> = ({
  open,
  onClose,
  onNavigate,
}) => {
  const [marking, setMarking] = useState(false);

  const handleDontShowAgain = async () => {
    setMarking(true);
    try {
      await welcomeApi.markSeen();
    } catch {
      // Non-fatal - if the POST fails (network glitch, CSRF race) we still
      // close the modal. The next app load will show it again which is
      // preferable to silently swallowing the error and leaving the user
      // confused. The backend is idempotent so a retry on the next load is safe.
    } finally {
      setMarking(false);
      onClose();
    }
  };

  const handleSkip = () => {
    // Close without marking seen. The modal will reappear on the next login.
    onClose();
  };

  const handleNavigate = (page: string) => {
    onClose();
    onNavigate?.(page);
  };

  return (
    <Dialog
      open={open}
      onClose={handleSkip}
      maxWidth="sm"
      fullWidth
      aria-labelledby="welcome-modal-title"
    >
      <DialogTitle id="welcome-modal-title" sx={{ pb: 1 }}>
        <Box
          sx={{
            display: "flex",
            alignItems: "center",
            gap: 1
          }}>
          <InfoOutlinedIcon color="primary" />
          <Typography variant="h6" component="span">
            Welcome to NETMapper
          </Typography>
        </Box>
      </DialogTitle>
      <DialogContent dividers sx={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
        {/* Product intro */}
        <Box>
          <Typography variant="body1" gutterBottom>
            NETMapper discovers switches, builds a live topology, and watches for
            changes.
          </Typography>
          <Typography variant="body2" sx={{
            color: "text.secondary"
          }}>
            Connect a managed switch, run a scan, and NETMapper builds a live
            inventory of MAC addresses, VLANs, ports, vendors, and hostnames -
            with full change-event history so you can see when devices appeared,
            moved, or disappeared.
          </Typography>
        </Box>

        <Divider />

        {/* Step 1 - Add first switch */}
        <Box>
          <Box
            sx={{
              display: "flex",
              alignItems: "center",
              gap: 1,
              mb: 1
            }}>
            <RouterIcon color="primary" fontSize="small" />
            <Typography variant="subtitle1" sx={{
              fontWeight: "bold"
            }}>
              1. Add your first switch
            </Typography>
          </Box>
          <Typography variant="body2" gutterBottom sx={{
            color: "text.secondary"
          }}>
            Go to <strong>Switches</strong> and click <strong>Add Switch</strong>.
            Supply the management IP, SSH credentials, and optionally pick the
            vendor (leave blank to let NETMapper auto-detect it).
          </Typography>
          <Button
            variant="outlined"
            size="small"
            startIcon={<RouterIcon />}
            onClick={() => handleNavigate('switches')}
            sx={{ mt: 1 }}
            aria-label="Go to Switches"
          >
            Go to Switches
          </Button>
        </Box>

        <Divider />

        {/* Step 2 - Run a scan */}
        <Box>
          <Box
            sx={{
              display: "flex",
              alignItems: "center",
              gap: 1,
              mb: 1
            }}>
            <TrackChangesIcon color="success" fontSize="small" />
            <Typography variant="subtitle1" sx={{
              fontWeight: "bold"
            }}>
              2. Run a scan
            </Typography>
          </Box>
          <Typography variant="body2" sx={{
            color: "text.secondary"
          }}>
            Once a switch is added, click the <strong>Scan</strong> icon in the
            AppBar (top-right) to discover all connected devices. The scan runs
            in the background - a progress chip shows live status. Set up
            automatic scan schedules under{' '}
            <strong>Settings &rarr; Schedules</strong>.
          </Typography>
        </Box>

        <Divider />

        {/* Step 3 - See the topology */}
        <Box>
          <Box
            sx={{
              display: "flex",
              alignItems: "center",
              gap: 1,
              mb: 1
            }}>
            <AccountTreeIcon color="secondary" fontSize="small" />
            <Typography variant="subtitle1" sx={{
              fontWeight: "bold"
            }}>
              3. See the topology
            </Typography>
          </Box>
          <Typography variant="body2" gutterBottom sx={{
            color: "text.secondary"
          }}>
            Open the <strong>Topology</strong> page to see a live graph of
            switches and their LLDP/CDP neighbors. Browse the{' '}
            <strong>Devices</strong> page for a full MAC-address inventory with
            per-device history.
          </Typography>
          <Button
            variant="outlined"
            size="small"
            startIcon={<AccountTreeIcon />}
            onClick={() => handleNavigate('topology')}
            sx={{ mt: 1 }}
            aria-label="Open Topology"
          >
            Open Topology
          </Button>
        </Box>
      </DialogContent>
      <DialogActions sx={{ justifyContent: 'space-between', px: 2 }}>
        <Link
          href="https://github.com/NX1X/NETMapper"
          target="_blank"
          rel="noopener noreferrer"
          variant="body2"
          underline="hover"
        >
          Documentation
        </Link>
        <Box
          sx={{
            display: "flex",
            gap: 1
          }}>
          <Button
            onClick={handleSkip}
            disabled={marking}
            color="inherit"
            aria-label="Skip welcome"
          >
            Skip
          </Button>
          <Button
            onClick={handleDontShowAgain}
            variant="contained"
            disabled={marking}
          >
            {marking ? 'Saving...' : "Don't show again"}
          </Button>
        </Box>
      </DialogActions>
    </Dialog>
  );
};
