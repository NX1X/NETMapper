// ContextHelpDrawer - right-side MUI Drawer that opens from the ? IconButton
// in page headers. Width 360px. Content is sourced from page-help.ts.
// Guide links open the guides bundled with this version, in the in-app guide
// viewer (pages/Docs.tsx), through the registry helpers in page-help.ts.
//
// Props:
//   open: boolean
//   page: string  - the page key (e.g. "dashboard")
//   onClose: () => void
//   onStartTour: () => void - callback that triggers the PageTour for this page

import React from 'react';
import {
  Box,
  Button,
  Divider,
  Drawer,
  IconButton,
  Link,
  List,
  ListItem,
  ListItemIcon,
  ListItemText,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  Close as CloseIcon,
  Feedback as FeedbackIcon,
  MenuBookOutlined as GuideIcon,
  PlayCircleOutlined as TourIcon,
  TaskAlt as TaskIcon,
} from '@mui/icons-material';
import { PAGE_HELP, inAppDocHref } from '../data/page-help';
import { NEW_ISSUE_URL } from '../branding';

function buildPageFeedbackUrl(pageTitle: string): string {
  return `${NEW_ISSUE_URL}?title=${encodeURIComponent(`[Feedback] ${pageTitle} page`)}`;
}

interface ContextHelpDrawerProps {
  open: boolean;
  page: string;
  onClose: () => void;
  /** Called when the user clicks "Take the tour". The caller mounts <PageTour>. */
  onStartTour: () => void;
  /** Whether a tour is defined for this page. */
  hasTour: boolean;
}

export const ContextHelpDrawer: React.FC<ContextHelpDrawerProps> = ({
  open,
  page,
  onClose,
  onStartTour,
  hasTour,
}) => {
  const help = PAGE_HELP[page];

  return (
    <Drawer
      anchor="right"
      open={open}
      onClose={onClose}
      slotProps={{
        paper: {
          sx: { width: 360, maxWidth: '100vw' },
          'aria-label': help ? `${help.title} help panel` : 'Help panel',
        }
      }}
    >
      {/* Header */}
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          px: 2,
          py: 1.5,
          borderBottom: 1,
          borderColor: "divider"
        }}>
        <Typography variant="h6" component="h2">
          {help ? `${help.title} Help` : 'Help'}
        </Typography>
        <Tooltip title="Close help panel">
          <IconButton onClick={onClose} aria-label="Close help panel" size="small">
            <CloseIcon />
          </IconButton>
        </Tooltip>
      </Box>
      {help ? (
        <Box sx={{ overflowY: 'auto', flexGrow: 1 }}>
          {/* Description */}
          <Box
            sx={{
              px: 2,
              py: 2
            }}>
            <Typography variant="body2" sx={{
              color: "text.secondary"
            }}>
              {help.description}
            </Typography>
          </Box>

          <Divider />

          {/* Extra topics */}
          {help.sections?.map((section) => (
            <React.Fragment key={section.title}>
              <Box sx={{ px: 2, py: 2 }} data-testid="page-help-section">
                <Typography variant="subtitle2" component="h3" gutterBottom>
                  {section.title}
                </Typography>
                <Typography variant="body2" sx={{ color: 'text.secondary' }}>
                  {section.body}
                </Typography>
                {section.doc && (
                  <Link
                    href={inAppDocHref(section.doc)}
                    onClick={onClose}
                    variant="body2"
                    sx={{ display: 'inline-block', mt: 1 }}
                  >
                    {section.linkLabel ?? 'Read more'}
                  </Link>
                )}
              </Box>
              <Divider />
            </React.Fragment>
          ))}

          {/* Common tasks */}
          <Box
            sx={{
              px: 2,
              pt: 2,
              pb: 1
            }}>
            <Typography variant="subtitle2" gutterBottom>
              Common tasks
            </Typography>
            <List dense disablePadding>
              {help.commonTasks.map((task) => (
                <ListItem key={task} disableGutters sx={{ py: 0.25 }}>
                  <ListItemIcon sx={{ minWidth: 28 }}>
                    <TaskIcon fontSize="small" color="primary" />
                  </ListItemIcon>
                  <ListItemText
                    primary={task}
                    slotProps={{
                      primary: { variant: 'body2' }
                    }}
                  />
                </ListItem>
              ))}
            </List>
          </Box>

          <Divider />

          {/* Actions */}
          <Box
            sx={{
              px: 2,
              py: 2,
              display: "flex",
              flexDirection: "column",
              gap: 1.5
            }}>
            {hasTour && (
              <Button
                variant="contained"
                startIcon={<TourIcon />}
                onClick={() => {
                  onClose();
                  onStartTour();
                }}
                aria-label={`Take the ${help.title} tour`}
              >
                Take the tour
              </Button>
            )}

            <Button
              variant="outlined"
              startIcon={<GuideIcon />}
              href={inAppDocHref(help.guide)}
              onClick={onClose}
              component="a"
              aria-label={`Open the ${help.title} guide`}
            >
              Open the guide
            </Button>

            <Button
              variant="outlined"
              startIcon={<FeedbackIcon />}
              href={buildPageFeedbackUrl(help.title)}
              target="_blank"
              rel="noopener noreferrer"
              component="a"
              aria-label={`Send feedback about the ${help.title} page`}
            >
              Send feedback
            </Button>
          </Box>
        </Box>
      ) : (
        <Box
          sx={{
            px: 2,
            py: 2
          }}>
          <Typography variant="body2" sx={{
            color: "text.secondary"
          }}>
            No help content is available for this page yet.
          </Typography>
        </Box>
      )}
    </Drawer>
  );
};
