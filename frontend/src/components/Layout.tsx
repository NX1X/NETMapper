// Main Layout Component with Navigation

import React, { useEffect, useState } from 'react';
import {
  AppBar,
  Avatar,
  Box,
  Button,
  Chip,
  CssBaseline,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  Drawer,
  IconButton,
  List,
  ListItem,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  ListSubheader,
  Menu,
  MenuItem,
  Toolbar,
  Tooltip,
  Typography,
  useMediaQuery,
  useTheme,
  Switch as MuiSwitch,
  FormControlLabel,
} from '@mui/material';
import {
  Menu as MenuIcon,
  Dashboard as DashboardIcon,
  Insights as StatisticsIcon,
  Devices as DevicesIcon,
  Router as RouterIcon,
  Hub as HubIcon,
  AccountTree as TopologyIcon,
  NotificationsActive as AlertsIcon,
  Brightness4 as DarkModeIcon,
  Brightness7 as LightModeIcon,
  Logout as LogoutIcon,
  LockReset as LockResetIcon,
  NetworkCheck as ScanningIcon,
  NetworkCheck as ToolsIcon,
  AdminPanelSettings as AdminPanelSettingsIcon,
  NewReleases as UpdateIcon,
  Psychology as AISettingsIcon,
  Chat as AIChatIcon,
  Security as SecurityIcon,
  ArchiveOutlined as RetiredIcon,
  BugReport as AnomalyIcon,
  Shield as PrivacyIcon,
  Person as ProfileIcon,
  ContentCopy as CopyIcon,
  MapOutlined as GuideIcon,
  Check as CheckIcon,
} from '@mui/icons-material';
import { useThemeContext } from '../hooks/useThemeContext';
import { useDensity, useDensityUser } from '../hooks/useDensity';
import type { Density } from '../theme/density';
import { FONT } from '../theme/tokens';
import { useOrganization } from '../hooks/useOrganization';
import { usePermissions } from '../hooks/usePermissions';
import { useFirstRunGuide } from '../hooks/useFirstRunGuide';
import { OrgLogo } from './OrgLogo';
import { ChangePasswordDialog } from './ChangePasswordDialog';
import { InstallPwaButton } from './InstallPwaButton';
import { BackToTop } from './BackToTop';
import { PrintFooter } from './print/PrintFooter';
import type { UpdateCheckResult } from '../types';
import { useExtensions, type ExtensionContext } from '../extensions';

const drawerWidth = 240;

// Table density choices in the account menu.
const DENSITY_CHOICES: ReadonlyArray<{ value: Density; label: string; hint: string }> = [
  { value: 'comfortable', label: 'Comfortable', hint: 'More space in tables and lists' },
  { value: 'compact', label: 'Compact', hint: 'More rows on the screen' },
];

// Guided update command shown in the update-available modal. NETMapper ships
// as Docker images (nx1x namespace); the operator runs this on the host to
// pull the newer images and recreate the containers.
const UPDATE_COMMAND = [
  'docker compose -f docker-compose.prod.yml pull',
  'docker compose -f docker-compose.prod.yml up -d',
].join('\n');

/** Live scan progress surfaced in the AppBar chip. Null = no scan running. */
export interface ScanProgressChipState {
  done: number;
  total: number;
  percent: number;
}

interface LayoutProps {
  children: React.ReactNode;
  currentPage: string;
  onNavigate: (page: string) => void;
  username?: string;
  /** Role of the authenticated user. Used to conditionally show admin nav item. */
  userRole?: string;
  onLogout?: () => void;
  /** When non-null, renders a progress chip in the AppBar showing scan status. */
  scanProgress?: ScanProgressChipState | null;
  /** When non-null and is_newer=true, shows an update-available chip. */
  updateCheck?: UpdateCheckResult | null;
  /** Context for AppBar widgets contributed by an edition module. */
  extensionContext?: ExtensionContext;
  /**
   * False hides the Tools entry (the user lacks `tools:run`, so every
   * /tools route would answer 403). Defaults to true.
   */
  canRunTools?: boolean;
}

export const Layout: React.FC<LayoutProps> = ({
  children,
  currentPage,
  onNavigate,
  username,
  // userRole is still accepted from App.tsx (the Settings
  // sub-page handles its own RBAC). The sidebar no longer gates entries
  // by role - everyone sees the unified Settings entry; non-admin users
  // simply see fewer sub-tabs inside it. Intentionally not destructured
  // here so it doesn't trigger no-unused-vars - the interface still
  // requires the prop, App.tsx still passes it.
  onLogout,
  scanProgress,
  updateCheck,
  extensionContext,
  canRunTools = true,
}) => {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [changePasswordOpen, setChangePasswordOpen] = useState(false);
  const [userMenuAnchor, setUserMenuAnchor] = useState<null | HTMLElement>(null);
  // Update-available modal state
  const [updateModalOpen, setUpdateModalOpen] = useState(false);
  const [updateCmdCopied, setUpdateCmdCopied] = useState(false);
  const userMenuOpen = Boolean(userMenuAnchor);
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down('sm'));
  const { mode, toggleTheme } = useThemeContext();
  const { profile: orgProfile } = useOrganization();
  // Hide entries the user cannot use; every route still checks on its own.
  const { can, isAdmin } = usePermissions();
  // Nav entries, page titles and AppBar widgets of enabled extensions.
  const extensions = useExtensions();
  // Reopens the first-run guide (null outside the guide provider).
  const firstRunGuide = useFirstRunGuide();
  const canQueryAi = can('ai:query');
  // Table density, saved per user (services/densityStore.ts).
  useDensityUser(username);
  const [density, setDensity] = useDensity();

  // Update document.title to org name when set.
  useEffect(() => {
    document.title = orgProfile?.name || 'NETMapper';
  }, [orgProfile?.name]);

  // User-menu helpers. The avatar/username chip in the AppBar opens this
  // menu; today it carries Change Password + Logout. Future additions
  // (Profile, API Keys, Theme preferences, ...) belong here too rather
  // than as more inline AppBar buttons.
  const openUserMenu = (e: React.MouseEvent<HTMLElement>) =>
    setUserMenuAnchor(e.currentTarget);
  const closeUserMenu = () => setUserMenuAnchor(null);
  const handleChangePassword = () => {
    closeUserMenu();
    setChangePasswordOpen(true);
  };
  // Self-service Profile page navigation.
  const handleProfile = () => {
    closeUserMenu();
    onNavigate('profile');
  };
  const handleAISettings = () => {
    closeUserMenu();
    onNavigate('ai-settings');
  };
  // Security sub-entry navigates to the 2FA setup page.
  const handleSecurity = () => {
    closeUserMenu();
    onNavigate('two-factor');
  };
  // Privacy & Telemetry - inside unified Settings.
  const handleTelemetrySettings = () => {
    closeUserMenu();
    onNavigate('telemetry-settings');
  };
  // Admin-only entries in user menu
  const handleRetiredAssets = () => {
    closeUserMenu();
    onNavigate('retired-assets');
  };
  const handleAnomalyResults = () => {
    closeUserMenu();
    onNavigate('anomaly-results');
  };
  const handleOpenGuide = () => {
    closeUserMenu();
    firstRunGuide?.open();
  };
  const handleLogoutClick = () => {
    closeUserMenu();
    if (onLogout) onLogout();
  };
  const userInitial = (username?.charAt(0) || '?').toUpperCase();

  const handleDrawerToggle = () => {
    setMobileOpen(!mobileOpen);
  };

  // Top-level nav. Schedules / Alerting / Logs / Admin /
  // Help moved into the unified Settings page (rendered as sub-tabs)
  // to declutter the sidebar. Their legacy hash routes still resolve
  // to Settings with the right initial tab so bookmarks keep working.
  const menuItems = [
    { text: 'Dashboard', icon: <DashboardIcon />, value: 'dashboard', tooltip: 'Overview: device counts, vendor chart, and last scan time' },
    { text: 'Statistics', icon: <StatisticsIcon />, value: 'statistics', tooltip: 'Read-only metrics: inventory churn, switch health, alert volume' },
    { text: 'Devices', icon: <DevicesIcon />, value: 'devices', tooltip: 'Browse and search all discovered network devices' },
    { text: 'Switches', icon: <RouterIcon />, value: 'switches', tooltip: 'Manage switches and trigger network scans' },
    { text: 'DHCP Leases', icon: <RouterIcon />, value: 'dhcp', tooltip: 'View DHCP lease snapshots from Kea Control Agent' },
    { text: 'Neighbors', icon: <HubIcon />, value: 'neighbors', tooltip: 'View LLDP/CDP neighbor relationships per switch' },
    { text: 'Topology', icon: <TopologyIcon />, value: 'topology', tooltip: 'Interactive graph of the physical network topology' },
    { text: 'Alerts', icon: <AlertsIcon />, value: 'alerts', tooltip: 'View triggered alerts for device state changes' },
    ...(canRunTools
      ? [
          {
            text: 'Tools',
            icon: <ToolsIcon />,
            value: 'tools',
            tooltip: 'Network diagnostic tools: DNS, ping, traceroute, port scan, MTU',
          },
        ]
      : []),
    // AI Chat needs ai:query: without it every question answers 403.
    ...(canQueryAi
      ? [
          {
            text: 'AI Chat',
            icon: <AIChatIcon />,
            value: 'ai-chat',
            tooltip: 'Ask the AI assistant about your network: devices, alerts, VLANs, switches',
          },
        ]
      : []),
  ];

  // describeChild: the tooltip becomes the item's description, so its
  // accessible name stays the visible text (axe label-content-name-mismatch).
  const renderNavItem = (item: { text: string; icon: React.ReactNode; value: string; tooltip?: string }) => (
    <ListItem key={item.value} disablePadding>
      <Tooltip title={item.tooltip ?? ''} placement="right" describeChild>
        <ListItemButton
          selected={currentPage === item.value}
          onClick={() => {
            onNavigate(item.value);
            if (isMobile) {
              setMobileOpen(false);
            }
          }}
        >
          <ListItemIcon>{item.icon}</ListItemIcon>
          <ListItemText primary={item.text} />
        </ListItemButton>
      </Tooltip>
    </ListItem>
  );

  // Bottom padding: the accessibility widget's button is fixed at the
  // bottom left (index.html). The nav can scroll its last item clear of it.
  const drawer = (
    <Box sx={{ pb: 10 }}>
      <Toolbar sx={{ gap: 1 }}>
        <OrgLogo
          logoUrl={orgProfile?.logo_url}
          alt={orgProfile?.name || 'NETMapper'}
          size={32}
          data-testid="drawer-logo"
        />
        <Typography variant="h6" noWrap component="div" data-testid="drawer-title">
          {orgProfile?.name || 'NETMapper'}
        </Typography>
      </Toolbar>
      <List>
        {[...menuItems, ...extensions.navItems].map(renderNavItem)}
      </List>
      <Divider />
      <List>
        {/* Single Settings entry replaces the previous
            Admin / Log Settings / Help / Schedules / Alerting Settings
            sidebar items - those are now sub-tabs of /settings. The
            "selected" check covers every legacy hash so the sidebar
            highlights correctly when an old bookmark lands on a
            sub-tab. */}
        <ListItem disablePadding>
          <Tooltip
            title="Schedules, alerting, logs, admin console, and help - in one place"
            placement="right"
            describeChild
          >
            <ListItemButton
              selected={[
                'settings',
                'schedules',
                'alerting-settings',
                'log-settings',
                'telemetry-settings',
                'admin',
                'help',
              ].includes(currentPage)}
              onClick={() => {
                onNavigate('settings');
                if (isMobile) setMobileOpen(false);
              }}
            >
              <ListItemIcon><AdminPanelSettingsIcon /></ListItemIcon>
              <ListItemText primary="Settings" />
            </ListItemButton>
          </Tooltip>
        </ListItem>
      </List>
    </Box>
  );

  return (
    <Box sx={{ display: 'flex', width: '100%' }} data-testid="layout-root">
      {/* Skip-to-content link - visually hidden until focused
          by a keyboard user; jumps past the AppBar/nav to the main content. */}
      <a href="#main" className="skip-link">
        Skip to content
      </a>
      <CssBaseline />
      <AppBar
        position="fixed"
        data-no-print="true"
        sx={{
          width: { sm: `calc(100% - ${drawerWidth}px)` },
          ml: { sm: `${drawerWidth}px` },
        }}
      >
        <Toolbar>
          <IconButton
            color="inherit"
            aria-label="open drawer"
            edge="start"
            onClick={handleDrawerToggle}
            // 44px touch target on phones.
            sx={{ mr: { xs: 1, sm: 2 }, display: { sm: 'none' }, minWidth: 44, minHeight: 44 }}
          >
            <MenuIcon />
          </IconButton>
          <Typography variant="h6" noWrap component="div" sx={{ flexGrow: 1 }} data-testid="appbar-title">
            {[...menuItems,
              { text: 'Help', value: 'help' },
              { text: 'Admin', value: 'admin' },
              { text: 'Log Settings', value: 'log-settings' },
              { text: 'AI Settings', value: 'ai-settings' },
              { text: 'Settings', value: 'settings' },
              { text: 'Organization', value: 'organization' },
              { text: 'Security', value: 'two-factor' },
              { text: 'Retired Assets', value: 'retired-assets' },
              { text: 'Anomaly Results', value: 'anomaly-results' },
              // telemetry-settings routes to unified Settings page
              { text: 'Settings', value: 'telemetry-settings' },
              { text: 'Legal Documents', value: 'legal' },
              { text: 'Guides', value: 'docs' },
              // Pages contributed by an edition module.
              ...extensions.pages.map((p) => ({ text: p.title, value: p.id })),
              { text: 'Compare Scans', value: 'scan-diff' },
              { text: 'Inventory report', value: 'inventory-report' },
            ].find(
              (item) => item.value === currentPage
            )?.text || (orgProfile?.name || 'NETMapper')}
          </Typography>
          {/* aria-live so screen readers announce scan progress changes. */}
          <span aria-live="polite" aria-atomic="true">
          {scanProgress != null && (
            <Tooltip title="A network scan is currently in progress">
              <Chip
                icon={<ScanningIcon />}
                label={`Scanning: ${scanProgress.done}/${scanProgress.total} (${scanProgress.percent}%)`}
                color="secondary"
                size="small"
                sx={{ mr: { xs: 1, sm: 2 }, fontWeight: 600, maxWidth: { xs: 132, sm: 'none' } }}
              />
            </Tooltip>
          )}
          </span>
          {/* AppBar widgets contributed by an edition module. */}
          {extensionContext != null &&
            extensions.headerWidgets.map((Widget, i) => (
              <Widget key={i} ctx={extensionContext} />
            ))}
          {/* PWA install button - renders only when beforeinstallprompt fires */}
          <InstallPwaButton />
          {/* Update-available chip (only when is_newer=true). Admins go to
              the Updates page (#/updates); others get the short dialog. */}
          {updateCheck != null && updateCheck.is_newer && (
            <Tooltip title="A new NETMapper release is available - click for details">
              <Chip
                icon={<UpdateIcon />}
                label={`Update available: ${updateCheck.latest_version}`}
                color="warning"
                size="small"
                onClick={() => (isAdmin ? onNavigate('updates') : setUpdateModalOpen(true))}
                sx={{ mr: { xs: 1, sm: 2 }, fontWeight: 600, cursor: 'pointer', maxWidth: { xs: 132, sm: 'none' } }}
                aria-label={`Update available: ${updateCheck.latest_version}`}
              />
            </Tooltip>
          )}
          <Tooltip title={mode === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}>
            <FormControlLabel
              control={
                <MuiSwitch
                  checked={mode === 'dark'}
                  onChange={toggleTheme}
                  icon={<LightModeIcon />}
                  checkedIcon={<DarkModeIcon />}
                  slotProps={{
                    input: { 'aria-label': mode === 'dark' ? 'Switch to light mode' : 'Switch to dark mode' }
                  }}
                />
              }
              label={mode === 'dark' ? 'Dark' : 'Light'}
              // Phones: the switch without its word, so the top bar fits
              // 360 px. The input keeps its aria-label.
              sx={{
                mr: { xs: 0, sm: 2 },
                '& .MuiFormControlLabel-label': { display: { xs: 'none', sm: 'inline' } },
              }}
            />
          </Tooltip>
          {username && (
            <Tooltip title="Account">
              <IconButton
                color="inherit"
                aria-label="Open account menu"
                onClick={openUserMenu}
                aria-controls={userMenuOpen ? 'user-menu' : undefined}
                aria-haspopup="true"
                aria-expanded={userMenuOpen ? 'true' : undefined}
                sx={{ ml: { xs: 0, sm: 2 } }}
              >
                <Avatar
                  sx={{
                    width: 32,
                    height: 32,
                    bgcolor: 'secondary.main',
                    fontSize: 14,
                  }}
                >
                  {userInitial}
                </Avatar>
              </IconButton>
            </Tooltip>
          )}
          <Menu
            id="user-menu"
            anchorEl={userMenuAnchor}
            open={userMenuOpen}
            onClose={closeUserMenu}
            anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }}
            transformOrigin={{ vertical: 'top', horizontal: 'right' }}
            slotProps={{
              paper: { sx: { minWidth: 220 } },
            }}
          >
            {username && (
              <MenuItem disabled sx={{ opacity: '1 !important' }}>
                <ListItemText
                  primary={username}
                  secondary="Signed in"
                  slotProps={{
                    primary: { noWrap: true }
                  }}
                />
              </MenuItem>
            )}
            <Divider />
            {/* Self-service Profile */}
            <MenuItem onClick={handleProfile} data-testid="user-menu-profile">
              <ListItemIcon>
                <ProfileIcon fontSize="small" />
              </ListItemIcon>
              <ListItemText primary="My profile" />
            </MenuItem>
            <MenuItem onClick={handleChangePassword}>
              <ListItemIcon>
                <LockResetIcon fontSize="small" />
              </ListItemIcon>
              <ListItemText primary="Change password" />
            </MenuItem>
            {canQueryAi && (
              <MenuItem onClick={handleAISettings}>
                <ListItemIcon>
                  <AISettingsIcon fontSize="small" />
                </ListItemIcon>
                <ListItemText primary="AI settings" />
              </MenuItem>
            )}
            {/* Security entry -> #/two-factor (TOTP 2FA setup) */}
            <MenuItem onClick={handleSecurity}>
              <ListItemIcon>
                <SecurityIcon fontSize="small" />
              </ListItemIcon>
              <ListItemText primary="Security" secondary="Two-factor authentication" />
            </MenuItem>
            {/* Privacy & Telemetry - visible to all users */}
            <MenuItem onClick={handleTelemetrySettings}>
              <ListItemIcon>
                <PrivacyIcon fontSize="small" />
              </ListItemIcon>
              <ListItemText primary="Privacy & Telemetry" secondary="Opt-in usage stats" />
            </MenuItem>
            {/* First-run guide - reopens the guide dialog at any time */}
            {firstRunGuide && (
              <MenuItem onClick={handleOpenGuide} data-testid="user-menu-first-run-guide">
                <ListItemIcon>
                  <GuideIcon fontSize="small" />
                </ListItemIcon>
                <ListItemText primary="First-run guide" secondary="Setup steps and links" />
              </MenuItem>
            )}
            {/* Admin-only entries (their API routes need the admin role).
                A MUI Menu takes no Fragment children, so each is gated. */}
            {isAdmin && (
              <MenuItem onClick={handleRetiredAssets}>
                <ListItemIcon>
                  <RetiredIcon fontSize="small" />
                </ListItemIcon>
                <ListItemText primary="Retired Assets" secondary="Admin" />
              </MenuItem>
            )}
            {isAdmin && (
              <MenuItem onClick={handleAnomalyResults}>
                <ListItemIcon>
                  <AnomalyIcon fontSize="small" />
                </ListItemIcon>
                <ListItemText primary="Anomaly Results" secondary="Admin" />
              </MenuItem>
            )}
            <Divider />
            <ListSubheader id="density-menu-label" sx={{ lineHeight: '32px' }}>
              Table density
            </ListSubheader>
            {DENSITY_CHOICES.map((choice) => (
              <MenuItem
                key={choice.value}
                role="menuitemradio"
                aria-checked={density === choice.value}
                aria-describedby="density-menu-label"
                onClick={() => setDensity(choice.value)}
                data-testid={`density-${choice.value}`}
              >
                <ListItemIcon>
                  {density === choice.value && <CheckIcon fontSize="small" />}
                </ListItemIcon>
                <ListItemText primary={choice.label} secondary={choice.hint} />
              </MenuItem>
            ))}
            {onLogout && <Divider />}
            {onLogout && (
              <MenuItem onClick={handleLogoutClick}>
                <ListItemIcon>
                  <LogoutIcon fontSize="small" />
                </ListItemIcon>
                <ListItemText primary="Logout" />
              </MenuItem>
            )}
          </Menu>
        </Toolbar>
      </AppBar>
      <Box
        component="nav"
        sx={{ width: { sm: drawerWidth }, flexShrink: { sm: 0 } }}
        aria-label="navigation"
      >
        <Drawer
          variant="temporary"
          open={mobileOpen}
          onClose={handleDrawerToggle}
          ModalProps={{
            keepMounted: true,
          }}
          sx={{
            display: { xs: 'block', sm: 'none' },
            '& .MuiDrawer-paper': { boxSizing: 'border-box', width: drawerWidth },
          }}
        >
          {drawer}
        </Drawer>
        <Drawer
          variant="permanent"
          sx={{
            display: { xs: 'none', sm: 'block' },
            '& .MuiDrawer-paper': { boxSizing: 'border-box', width: drawerWidth },
          }}
          open
        >
          {drawer}
        </Drawer>
      </Box>
      <Box
        id="main"
        component="main"
        sx={{
          flexGrow: 1,
          // A flex item defaults to min-width:auto, so wide content (tables,
          // DataGrid) stretched <main> past the viewport. minWidth 0 lets it
          // shrink to the space left of the drawer; children scroll inside.
          minWidth: 0,
          // S10 followup: minimal padding so pages truly use the
          // viewport. Down to 8px horizontal, 12px vertical. Pages
          // that want padding handle it themselves (every existing
          // page already wraps content in <Box> or <Paper>).
          px: 1,
          py: 1.5,
          width: { sm: `calc(100% - ${drawerWidth}px)` },
          mt: 8,
        }}
      >
        {children}
        {/* "NETMapper <version>, printed <date>": on paper only. */}
        <PrintFooter />
      </Box>
      <BackToTop />
      {username && (
        <ChangePasswordDialog
          open={changePasswordOpen}
          username={username}
          onClose={() => setChangePasswordOpen(false)}
        />
      )}
      {/* Update-available modal (plain text release notes,
          no dangerouslySetInnerHTML). */}
      {updateCheck != null && (
        <Dialog
          open={updateModalOpen}
          onClose={() => setUpdateModalOpen(false)}
          maxWidth="sm"
          fullWidth
          aria-labelledby="update-modal-title"
        >
          <DialogTitle id="update-modal-title">
            NETMapper {updateCheck.latest_version} available
          </DialogTitle>
          <DialogContent>
            {updateCheck.release_notes && (
              <Typography variant="body2" sx={{ whiteSpace: 'pre-wrap', mb: 2 }}>
                {updateCheck.release_notes}
              </Typography>
            )}
            <Typography variant="body2" sx={{ mb: 1 }}>
              To update, run this on the host where NETMapper is deployed:
            </Typography>
            <Box
              component="pre"
              sx={{
                m: 0,
                mb: 1,
                p: 1.5,
                borderRadius: 1,
                bgcolor: 'action.hover',
                fontFamily: FONT.mono,
                fontSize: '0.8125rem',
                whiteSpace: 'pre-wrap',
                overflowX: 'auto',
              }}
            >
              {UPDATE_COMMAND}
            </Box>
            <Button
              size="small"
              variant="outlined"
              startIcon={<CopyIcon />}
              aria-label="copy update command"
              onClick={() => {
                navigator.clipboard.writeText(UPDATE_COMMAND).then(() => {
                  setUpdateCmdCopied(true);
                  setTimeout(() => setUpdateCmdCopied(false), 2000);
                });
              }}
            >
              {updateCmdCopied ? 'Copied!' : 'Copy command'}
            </Button>
          </DialogContent>
          <DialogActions>
            <Button onClick={() => setUpdateModalOpen(false)}>Close</Button>
            <Button
              variant="contained"
              component="a"
              href="https://hub.docker.com/r/nx1x/netmapper-backend/tags"
              target="_blank"
              rel="noopener noreferrer"
            >
              View on Docker Hub
            </Button>
          </DialogActions>
        </Dialog>
      )}
    </Box>
  );
};
