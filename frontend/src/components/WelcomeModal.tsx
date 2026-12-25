// WelcomeModal - Onboarding dialog shown on first login when welcome_seen=false.
//
// Endpoints consumed:
//   GET  /me/welcome-status  -> {welcome_seen: boolean}  (called from App.tsx)
//   POST /me/welcome-seen    -> 204  (called by "Don't show again" button)
//
// The modal is a single scrollable dialog with a product intro and 3 numbered
// next steps. All steps are visible at once so the user can skim and dismiss.
//
// Field Notebook style: serif title (the theme's h4), short plain text, a
// numbered list with hairline rules between the steps, and no shadow other
// than the dialog's own. Colours come from the theme palette, so dark mode
// follows. Each step links to its guide; the URLs live in
// data/page-help.ts (WELCOME_GUIDE_LINKS), not here.
//
// The step text must match the UI: the Start Scan button sits at the top of
// the Dashboard and Switches pages, Schedules is a tab of Settings (the last
// entry of the side menu), and Switches, Devices and Topology are side-menu
// entries.
//
// A user who cannot add switches or start scans (a viewer) gets steps 1
// and 2 as "Browse the switches" and "Follow the scans" instead.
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
  Link,
  Typography,
} from '@mui/material';
import RouterIcon from '@mui/icons-material/Router';
import AccountTreeIcon from '@mui/icons-material/AccountTree';
import { welcomeApi } from '../services/api';
import { usePermissions } from '../hooks/usePermissions';
import { BrandMark } from './BrandMark';
import { WELCOME_GUIDE_LINKS, type GuideLink } from '../data/page-help';

export interface WelcomeModalProps {
  open: boolean;
  onClose: () => void;
  onNavigate?: (page: string) => void;
}

interface StepActionDef {
  label: string;
  page: string;
  icon: React.ReactNode;
}

interface WelcomeStep {
  title: string;
  body: React.ReactNode;
  guide: GuideLink;
  action?: StepActionDef;
}

/** Outlined button that closes the dialog and opens a page. */
const StepAction: React.FC<{ action: StepActionDef; onNavigate: (page: string) => void }> = ({
  action,
  onNavigate,
}) => (
  <Button
    variant="outlined"
    size="small"
    startIcon={action.icon}
    onClick={() => onNavigate(action.page)}
    aria-label={action.label}
  >
    {action.label}
  </Button>
);

const STEPS: WelcomeStep[] = [
  {
    title: 'Add your first switch',
    body: (
      <>
        Open <strong>Switches</strong> in the side menu and click{' '}
        <strong>Add Switch</strong>. Enter a name, the management IP address
        and the SSH login. Leave <strong>Device Type</strong> blank to detect
        the vendor automatically.
      </>
    ),
    guide: WELCOME_GUIDE_LINKS.addSwitch,
    action: { label: 'Go to Switches', page: 'switches', icon: <RouterIcon /> },
  },
  {
    title: 'Run a scan',
    body: (
      <>
        Click <strong>Start Scan</strong> at the top of the{' '}
        <strong>Dashboard</strong> or <strong>Switches</strong> page. The scan
        runs in the background, and a chip in the top bar shows its progress.
        To scan on a timer, open <strong>Settings</strong> in the side menu,
        then the <strong>Schedules</strong> tab.
      </>
    ),
    guide: WELCOME_GUIDE_LINKS.scanSchedules,
  },
  {
    title: 'See the topology',
    body: (
      <>
        Open <strong>Topology</strong> in the side menu to see your switches
        and their LLDP/CDP neighbors. <strong>Devices</strong> lists every MAC
        address found, with its history.
      </>
    ),
    guide: WELCOME_GUIDE_LINKS.topology,
    action: { label: 'Open Topology', page: 'topology', icon: <AccountTreeIcon /> },
  },
];

// Steps 1 and 2 for a user who cannot add switches or start scans (a
// viewer): they say where to look, not what to set up.
const BROWSE_SWITCHES_STEP: WelcomeStep = {
  title: 'Browse the switches',
  body: (
    <>
      Open <strong>Switches</strong> in the side menu to see the switches an
      administrator has added, with their status and last scan.
    </>
  ),
  guide: WELCOME_GUIDE_LINKS.addSwitch,
  action: { label: 'Go to Switches', page: 'switches', icon: <RouterIcon /> },
};

const FOLLOW_SCANS_STEP: WelcomeStep = {
  title: 'Follow the scans',
  body: (
    <>
      Scans run in the background, on a schedule or when an administrator or
      operator starts one. The <strong>Dashboard</strong> shows when the last
      scan finished.
    </>
  ),
  guide: WELCOME_GUIDE_LINKS.scanSchedules,
};

export const WelcomeModal: React.FC<WelcomeModalProps> = ({
  open,
  onClose,
  onNavigate,
}) => {
  const [marking, setMarking] = useState(false);
  // Users who cannot add switches or start scans get the browse steps.
  const { can } = usePermissions();
  const steps: WelcomeStep[] = [
    can('switches:write') ? STEPS[0] : BROWSE_SWITCHES_STEP,
    can('scan:trigger') ? STEPS[1] : FOLLOW_SCANS_STEP,
    STEPS[2],
  ];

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
      <DialogTitle
        id="welcome-modal-title"
        component="div"
        sx={{ display: 'flex', alignItems: 'center', gap: 1.5, pt: 3, pb: 1 }}
      >
        <BrandMark size={32} />
        {/* h4 is the theme's serif title style, in navy (light navy in dark
            mode). Slightly smaller than a page title, as it sits in a dialog. */}
        <Typography variant="h4" component="h2" sx={{ fontSize: '1.625rem' }}>
          Welcome to NETMapper
        </Typography>
      </DialogTitle>
      <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
        <Box>
          <Typography variant="body1" sx={{ mb: 0.5 }}>
            NETMapper discovers switches, builds a live topology, and watches for
            changes.
          </Typography>
          <Typography variant="body2" sx={{ color: 'text.secondary' }}>
            Three steps to get going:
          </Typography>
        </Box>

        <Box component="ol" sx={{ listStyle: 'none', m: 0, p: 0 }}>
          {steps.map((step, i) => (
            <Box
              component="li"
              key={step.title}
              sx={{
                display: 'flex',
                gap: 2,
                py: 2,
                borderTop: 1,
                borderColor: 'divider',
              }}
            >
              {/* Step number: navy outline and figure, decorative. The list
                  itself carries the order for screen readers. */}
              <Box
                aria-hidden="true"
                sx={{
                  flexShrink: 0,
                  width: 32,
                  height: 32,
                  borderRadius: '50%',
                  border: 1.5,
                  borderColor: 'primary.main',
                  color: 'primary.main',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontFamily: (theme) => theme.typography.h4.fontFamily,
                  fontWeight: 600,
                  fontSize: '1rem',
                }}
              >
                {i + 1}
              </Box>
              <Box sx={{ minWidth: 0 }}>
                <Typography variant="subtitle1" component="h3" sx={{ mb: 0.5 }}>
                  {step.title}
                </Typography>
                <Typography variant="body2" sx={{ color: 'text.secondary' }}>
                  {step.body}
                </Typography>
                <Box
                  sx={{
                    mt: 1.25,
                    display: 'flex',
                    alignItems: 'center',
                    flexWrap: 'wrap',
                    gap: 2,
                  }}
                >
                  {step.action && (
                    <StepAction action={step.action} onNavigate={handleNavigate} />
                  )}
                  <Link
                    href={step.guide.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    variant="body2"
                    underline="always"
                  >
                    {step.guide.label}
                  </Link>
                </Box>
              </Box>
            </Box>
          ))}
        </Box>
      </DialogContent>
      <DialogActions
        sx={{
          justifyContent: 'space-between',
          px: 3,
          py: 2,
          borderTop: 1,
          borderColor: 'divider',
        }}
      >
        <Link
          href={WELCOME_GUIDE_LINKS.documentation.url}
          target="_blank"
          rel="noopener noreferrer"
          variant="body2"
          underline="hover"
        >
          {WELCOME_GUIDE_LINKS.documentation.label}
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
