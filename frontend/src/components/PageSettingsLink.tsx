// Cross-page nav helper.
//
// Small gear-icon IconButton that navigates to a Settings sub-tab. Sits in a
// page's toolbar next to the title and gives the operator a one-click jump
// from "the page where I see the data" to "the page where I configure the
// data". Every page-to-Settings mapping is listed in
// frontend/src/pages/settingsHash.ts and reused here via the same string
// keys the hash router accepts.
//
// Example placement (in a page header):
//
//   <Stack direction="row" alignItems="center" spacing={1}>
//     <Typography variant="h4" component="h1">Devices</Typography>
//     <PageSettingsLink onNavigate={onNavigate} target="organization"
//       label="Open data handling settings" />
//   </Stack>
//
// The wrapper <span> is needed so MUI Tooltip can attach to the IconButton
// when it is potentially disabled - keeps the pattern consistent across all
// pages even though disabled is not currently used here.

import React from 'react';
import { IconButton, Tooltip } from '@mui/material';
import SettingsIcon from '@mui/icons-material/Settings';

export interface PageSettingsLinkProps {
  /** Hash-route key App.tsx accepts (see settingsHash.ts SETTINGS_HASH_MAP keys). */
  target:
    | 'settings'
    | 'organization'
    | 'schedules'
    | 'alerting-settings'
    | 'log-settings'
    | 'dhcp-sources'
    | 'ai-settings'
    | 'telemetry-settings';
  /**
   * Page's nav callback. Receives the same string the App.tsx hash router
   * accepts. If omitted, the component falls back to setting
   * `window.location.hash` directly - that hits the same useHashRoute
   * subscriber and produces the same navigation, but the prop is cleaner
   * when the parent already has its own onNavigate plumbing.
   */
  onNavigate?: (page: string) => void;
  /** aria-label + tooltip copy, e.g. "Open AI Settings". */
  label: string;
  /** Tighten the icon size in dense toolbars. Default 'small'. */
  size?: 'small' | 'medium';
}

export const PageSettingsLink: React.FC<PageSettingsLinkProps> = ({
  target,
  onNavigate,
  label,
  size = 'small',
}) => {
  const handleClick = () => {
    if (onNavigate) {
      onNavigate(target);
    } else {
      // Same channel useHashRoute listens to; behaves identically.
      window.location.hash = `#/${target}`;
    }
  };
  return (
    <Tooltip title={label}>
      <span>
        <IconButton
          aria-label={label}
          onClick={handleClick}
          size={size}
          data-testid={`page-settings-link-${target}`}
        >
          <SettingsIcon fontSize={size === 'small' ? 'small' : 'medium'} />
        </IconButton>
      </span>
    </Tooltip>
  );
};
