// Help & Support Page
//
// Lists every channel a user can use to reach the NETMapper maintainer,
// plus a security-disclosure notice and a brief feature reference.
// This page is part of the public-release prep (ROADMAP: "Help & Support").

import React, { useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  Divider,
  List,
  ListItem,
  ListItemIcon,
  ListItemText,
  Paper,
  Stack,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  BugReport as BugReportIcon,
  ContactMail as ContactMailIcon,
  LinkedIn as LinkedInIcon,
  Email as EmailIcon,
  MenuBook as DocsIcon,
  Security as SecurityIcon,
  Dashboard as DashboardIcon,
  Devices as DevicesIcon,
  Router as RouterIcon,
  Schedule as ScheduleIcon,
  Hub as HubIcon,
  AccountTree as TopologyIcon,
  NotificationsActive as AlertsIcon,
  Tune as AlertingSettingsIcon,
  PlayCircleOutlined as TourIcon,
  Feedback as FeedbackIcon,
  Science as DiagnosticsIcon,
} from '@mui/icons-material';
import { getTourPageKeys, resetTourSeen } from '../hooks/usePageTours';
import { SendDiagnosticsDialog } from '../components/SendDiagnosticsDialog';
import { getRecent } from '../utils/diagnosticsBuffer';
import { useOrganization } from '../hooks/useOrganization';
import { CONTACT_URL, ISSUES_URL, supportHref, supportLabel } from '../branding';

// Contact channel URLs.
const GITHUB_ISSUES_URL = `${ISSUES_URL}/new/choose`;
const LINKEDIN_URL = 'https://linkedin.com/in/edenporat';
const SECURITY_POLICY_URL = 'https://github.com/NX1X/NETMapper/security/policy';
const DOCS_URL = 'https://github.com/NX1X/NETMapper/tree/main/docs';

// Human-readable labels for the pages that have tours defined.
const TOUR_PAGE_LABELS: Record<string, string> = {
  dashboard: 'Dashboard',
  devices: 'Devices',
  switches: 'Switches',
  topology: 'Topology',
  'ai-chat': 'AI Chat',
  schedules: 'Schedules',
};

// Feature list sourced from the nav items in Layout.tsx so the two stay in sync.
const FEATURE_REFERENCE = [
  {
    icon: <DashboardIcon fontSize="small" />,
    primary: 'Dashboard',
    secondary: 'Live statistics: device counts, vendor breakdown, and last-scan time.',
  },
  {
    icon: <DevicesIcon fontSize="small" />,
    primary: 'Devices',
    secondary: 'Browse and search every discovered network device with its details.',
  },
  {
    icon: <RouterIcon fontSize="small" />,
    primary: 'Switches',
    secondary: 'Manage switch credentials and trigger manual network scans.',
  },
  {
    icon: <ScheduleIcon fontSize="small" />,
    primary: 'Schedules',
    secondary: 'Configure recurring scan schedules so discovery runs automatically.',
  },
  {
    icon: <HubIcon fontSize="small" />,
    primary: 'Neighbors',
    secondary: 'Inspect LLDP/CDP neighbor relationships reported by each switch.',
  },
  {
    icon: <TopologyIcon fontSize="small" />,
    primary: 'Topology',
    secondary: 'Interactive graph view of the physical network topology.',
  },
  {
    icon: <AlertsIcon fontSize="small" />,
    primary: 'Alerts',
    secondary: 'View triggered alerts for device state changes and threshold breaches.',
  },
  {
    icon: <AlertingSettingsIcon fontSize="small" />,
    primary: 'Alerting Settings',
    secondary: 'Configure notification channels (email, webhook) and alert rules.',
  },
];

export const Help: React.FC = () => {
  const [diagOpen, setDiagOpen] = useState(false);
  // Capture the ring-buffer snapshot at open time so the dialog shows the
  // errors that existed when the user clicked "Send diagnostics".
  const [recentErrors, setRecentErrors] = useState<string[]>([]);
  const { profile: orgProfile } = useOrganization();
  // The operator-configured support email is the only email ever shown.
  // Without one, the channel points at the public contact form.
  const supportEmail = orgProfile?.support_email;
  const supportLink = supportHref(supportEmail);
  const supportText = supportEmail ? supportLabel(supportEmail) : 'Contact';
  const feedbackHref = supportHref(supportEmail, '[NETMapper] Feedback');

  const handleOpenDiag = () => {
    setRecentErrors(getRecent());
    setDiagOpen(true);
  };

  return (
    <Box sx={{ maxWidth: 800, mx: 'auto', py: 2 }}>
      <Typography variant="h4" gutterBottom>
        Help & Support
      </Typography>
      <Typography
        variant="body1"
        sx={{
          color: "text.secondary",
          mb: 3
        }}>
        Choose the channel that best fits your need. GitHub Issues is the
        preferred channel for anything tracked publicly.
      </Typography>
      {/* ---- Contact channels ---- */}
      <Paper variant="outlined" sx={{ mb: 3, p: 3 }}>
        <Typography variant="h6" gutterBottom>
          Contact channels
        </Typography>

        <Stack spacing={2}>
          {/* 1. GitHub Issues - primary channel */}
          <Box>
            <Typography variant="subtitle2" gutterBottom>
              1. GitHub Issues (preferred)
            </Typography>
            <Typography
              variant="body2"
              sx={{
                color: "text.secondary",
                mb: 1
              }}>
              Bug reports and feature requests - tracked publicly, fastest
              response time.
            </Typography>
            <Tooltip title="Open a new issue or feature request on GitHub">
              <Button
                variant="contained"
                color="primary"
                startIcon={<BugReportIcon />}
                href={GITHUB_ISSUES_URL}
                target="_blank"
                rel="noopener noreferrer"
                component="a"
              >
                Open a GitHub Issue
              </Button>
            </Tooltip>
          </Box>

          <Divider />

          {/* 2. Contact form (off-app) */}
          <Box>
            <Typography variant="subtitle2" gutterBottom>
              2. Contact form (off-app)
            </Typography>
            <Typography
              variant="body2"
              sx={{
                color: "text.secondary",
                mb: 1
              }}>
              Reach the maintainer directly for anything that should not be
              tracked publicly.
            </Typography>
            <Tooltip title="Open the NX1X LAB contact form">
              <Button
                variant="outlined"
                startIcon={<ContactMailIcon />}
                href={CONTACT_URL}
                target="_blank"
                rel="noopener noreferrer"
                component="a"
              >
                Open contact form
              </Button>
            </Tooltip>
          </Box>

          <Divider />

          {/* 3. LinkedIn */}
          <Box>
            <Typography variant="subtitle2" gutterBottom>
              3. LinkedIn
            </Typography>
            <Typography
              variant="body2"
              sx={{
                color: "text.secondary",
                mb: 1
              }}>
              Direct reach for professional enquiries and networking.
            </Typography>
            <Tooltip title="Connect with the maintainer on LinkedIn">
              <Button
                variant="outlined"
                startIcon={<LinkedInIcon />}
                href={LINKEDIN_URL}
                target="_blank"
                rel="noopener noreferrer"
                component="a"
              >
                Connect on LinkedIn
              </Button>
            </Tooltip>
          </Box>

          <Divider />

          {/* 4. Email fallback: operator support email, or the contact form */}
          <Box>
            <Typography variant="subtitle2" gutterBottom>
              4. Email (fallback)
            </Typography>
            <Typography
              variant="body2"
              sx={{
                color: "text.secondary",
                mb: 1
              }}>
              {supportEmail
                ? 'Always-works channel for anything that does not fit the above.'
                : 'No support email is configured for this installation. Use the contact form for anything that does not fit the above.'}
            </Typography>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <EmailIcon fontSize="small" color="action" />
              <Typography variant="body1">
                {supportEmail ? (
                  <a href={supportLink}>{supportText}</a>
                ) : (
                  <a href={supportLink} target="_blank" rel="noopener noreferrer">
                    {supportText}
                  </a>
                )}
              </Typography>
            </Box>
          </Box>
        </Stack>
      </Paper>
      {/* ---- Documentation ---- */}
      <Paper variant="outlined" sx={{ mb: 3, p: 3 }}>
        <Typography variant="h6" gutterBottom>
          Documentation
        </Typography>
        <Typography
          variant="body2"
          sx={{
            color: "text.secondary",
            mb: 1
          }}>
          The docs site is not yet live. In the meantime the source docs are
          available in the repository.
        </Typography>
        <Button
          variant="outlined"
          startIcon={<DocsIcon />}
          href={DOCS_URL}
          target="_blank"
          rel="noopener noreferrer"
          component="a"
        >
          Browse docs on GitHub
        </Button>
      </Paper>
      {/* ---- Security disclosure ---- */}
      <Paper variant="outlined" sx={{ mb: 3, p: 3 }}>
        <Typography variant="h6" gutterBottom>
          Security disclosure
        </Typography>
        <Alert severity="warning" sx={{ mb: 2 }}>
          Found a security vulnerability? Please use private disclosure (NOT
          GitHub Issues).
        </Alert>
        <Typography
          variant="body2"
          sx={{
            color: "text.secondary",
            mb: 1
          }}>
          Follow the project&apos;s responsible-disclosure policy to report
          vulnerabilities privately before any public discussion.
        </Typography>
        <Button
          variant="outlined"
          color="warning"
          startIcon={<SecurityIcon />}
          href={SECURITY_POLICY_URL}
          target="_blank"
          rel="noopener noreferrer"
          component="a"
        >
          View security policy
        </Button>
      </Paper>
      {/* ---- Feature reference ---- */}
      <Paper variant="outlined" sx={{ mb: 3, p: 3 }}>
        <Typography variant="h6" gutterBottom>
          Feature reference
        </Typography>
        <Typography
          variant="body2"
          sx={{
            color: "text.secondary",
            mb: 1
          }}>
          A brief overview of each section in the navigation.
        </Typography>
        <List dense>
          {FEATURE_REFERENCE.map((item) => (
            <ListItem key={item.primary} disableGutters>
              <ListItemIcon sx={{ minWidth: 36 }}>{item.icon}</ListItemIcon>
              <ListItemText
                primary={item.primary}
                secondary={item.secondary}
              />
            </ListItem>
          ))}
        </List>
      </Paper>
      {/* ---- Take a tour ---- */}
      <Paper variant="outlined" sx={{ mb: 3, p: 3 }}>
        <Typography variant="h6" gutterBottom>
          Take a tour
        </Typography>
        <Typography
          variant="body2"
          sx={{
            color: "text.secondary",
            mb: 2
          }}>
          Each page has a built-in walkthrough. Click a button below to reset the tour
          for that page. The tour will play automatically the next time you visit it.
        </Typography>
        <Stack spacing={1}>
          {getTourPageKeys().map((pageKey) => (
            <Box
              key={pageKey}
              sx={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 2
              }}>
              <Box
                sx={{
                  display: "flex",
                  alignItems: "center",
                  gap: 1
                }}>
                <TourIcon fontSize="small" color="primary" />
                <Typography variant="body2">
                  {TOUR_PAGE_LABELS[pageKey] ?? pageKey}
                </Typography>
                <Chip label="tour available" size="small" color="primary" variant="outlined" />
              </Box>
              <Tooltip title={`Reset the ${TOUR_PAGE_LABELS[pageKey] ?? pageKey} tour so it plays on your next visit`}>
                <Button
                  size="small"
                  variant="outlined"
                  onClick={() => {
                    resetTourSeen(pageKey);
                    // Navigate to the page so the tour fires immediately.
                    window.location.hash = `#/${pageKey}`;
                  }}
                  aria-label={`Reset ${TOUR_PAGE_LABELS[pageKey] ?? pageKey} tour`}
                >
                  Reset + go
                </Button>
              </Tooltip>
            </Box>
          ))}
        </Stack>
      </Paper>
      {/* ---- Feedback channel ---- */}
      <Paper variant="outlined" sx={{ mb: 3, p: 3 }}>
        <Typography variant="h6" gutterBottom>
          Feedback
        </Typography>
        <Typography
          variant="body2"
          sx={{
            color: "text.secondary",
            mb: 2
          }}>
          NETMapper is pre-1.0. Your feedback directly shapes what ships in
          1.0.0. Please share anything - bugs, confusing UI, missing features,
          or things that just feel off.
        </Typography>
        <Stack direction="row" spacing={1} useFlexGap sx={{
          flexWrap: "wrap"
        }}>
          <Tooltip title={supportEmail ? 'Send feedback by email' : 'Send feedback via the contact form'}>
            <Button
              variant="contained"
              startIcon={<FeedbackIcon />}
              href={feedbackHref}
              component="a"
              aria-label="Send feedback"
              {...(supportEmail ? {} : { target: '_blank', rel: 'noopener noreferrer' })}
            >
              Send feedback
            </Button>
          </Tooltip>
          <Tooltip title="Open a GitHub issue for tracked bugs or feature requests">
            <Button
              variant="outlined"
              startIcon={<BugReportIcon />}
              href={GITHUB_ISSUES_URL}
              target="_blank"
              rel="noopener noreferrer"
              component="a"
              aria-label="Open a GitHub issue"
            >
              Open a GitHub issue
            </Button>
          </Tooltip>
        </Stack>
      </Paper>
      {/* ---- Send diagnostics ---- */}
      <Paper variant="outlined" sx={{ p: 3 }}>
        <Typography variant="h6" gutterBottom>
          Send diagnostics
        </Typography>
        <Typography
          variant="body2"
          sx={{
            color: "text.secondary",
            mb: 2
          }}>
          Generate a diagnostic report that includes your browser details,
          current page, recent errors, and your role - so you can paste it
          into a bug report or GitHub issue without having to gather the
          information manually. Nothing is uploaded automatically.
        </Typography>
        <Tooltip title="Open the diagnostics report composer">
          <Button
            variant="outlined"
            startIcon={<DiagnosticsIcon />}
            onClick={handleOpenDiag}
            aria-label="send diagnostics"
          >
            Send diagnostics
          </Button>
        </Tooltip>
      </Paper>
      <SendDiagnosticsDialog
        open={diagOpen}
        onClose={() => setDiagOpen(false)}
        recentErrors={recentErrors}
      />
    </Box>
  );
};
