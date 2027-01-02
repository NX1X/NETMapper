// Settings page - unified home for the admin-area pages (Admin, Log
// Settings, Alerting Settings, Schedules) plus Help. Each page is
// embedded inside an MUI Tab.
//
// Layout:
//   - md and up: 220px left-nav vertical Tabs + flexible right body.
//   - sm and below: horizontal scrollable Tabs above the body.
// Tabs include General, Telemetry and About.
// Legacy hash routes still deep-link to the right sub-tab.
//
// RBAC: non-admin users only see General / Schedules / Alerting /
// AI / Telemetry / Help / About. Admin and Log Settings / DHCP Sources
// sub-tabs are hidden (components also gate server-side regardless).
// The AI tab needs ai:query.
//
// Extra behaviour:
//   1. Search bar above the nav - filters tabs by label + keywords.
//   2. Last-active tab persistence via usePreference.
//   3. Visual grouping of tabs into sections (Operational / Data /
//      Integrations / Admin / Resources) with subheaders in desktop
//      nav. Mobile keeps a flat horizontal scroll but with section
//      label rows between groups (TypeScript-friendly approach using
//      a mixed items array rendered as ListSubheader + Tab).

import React, { useMemo, useState } from 'react';
import {
  Box,
  Button,
  Divider,
  Grid,
  InputAdornment,
  ListSubheader,
  Paper,
  Tab,
  Tabs,
  TextField,
  Typography,
  useMediaQuery,
  useTheme,
} from '@mui/material';
import SearchIcon from '@mui/icons-material/Search';
import { Schedules } from './Schedules';
import { AlertingSettings } from './AlertingSettings';
import { LogSettings } from './LogSettings';
import { AdvancedSettings } from './AdvancedSettings';
import { Updates } from './Updates';
import { Admin } from './Admin';
import { Help } from './Help';
import { DhcpSources } from './DhcpSources';
import { AISettings } from './AISettings';
import TelemetrySettingsPage from './TelemetrySettings';
import OrganizationSettingsPage from './OrganizationSettings';
import { useOrganization } from '../hooks/useOrganization';
import { usePreference } from '../hooks/usePreference';
import { usePermissions } from '../hooks/usePermissions';
import type { PermissionKey } from '../types';
import type { SettingsTab } from './settingsHash';
import { useExtensions } from '../extensions';
import { WEBSITE_URL } from '../branding';
import { RelatedProjects } from '../components/RelatedProjects';
import { BrandMark } from '../components/BrandMark';

type SettingsSection = 'Operational' | 'Data' | 'Integrations' | 'Admin' | 'Resources';

interface SettingsProps {
  initialTab?: SettingsTab;
  /** When true the caller explicitly navigated via a hash route, so
   *  initialTab wins over the persisted preference. Defaults to false. */
  hashRouted?: boolean;
  /** Forwarded to Admin so its sub-routes can RBAC. */
  userRole?: string;
}

interface TabDef {
  value: SettingsTab;
  label: string;
  adminOnly: boolean;
  /** Permission the whole tab needs; the tab is hidden without it. */
  requires?: PermissionKey;
  section: SettingsSection;
  keywords: string;
  render: (userRole?: string) => React.ReactNode;
}

/** General tab - theme toggle placeholder + version info. */
const GeneralTab: React.FC = () => (
  <Box>
    <Typography variant="h5" gutterBottom>
      General
    </Typography>
    <Typography variant="body2" gutterBottom sx={{
      color: "text.secondary"
    }}>
      Application-wide preferences. Theme is controlled via the AppBar
      toggle. Additional preferences (language, date format) are planned
      for a future release.
    </Typography>
    <Paper variant="outlined" sx={{ p: 2, mt: 2, maxWidth: 480 }}>
      <Typography variant="subtitle2" gutterBottom>
        NETMapper version
      </Typography>
      <Typography variant="body2" sx={{
        color: "text.secondary"
      }}>
        v0.1.0 (pre-stable)
      </Typography>
      <Divider sx={{ my: 1.5 }} />
      <Typography variant="subtitle2" gutterBottom>
        Theme
      </Typography>
      <Typography variant="body2" sx={{
        color: "text.secondary"
      }}>
        Use the Dark / Light toggle in the top-right of the AppBar to
        switch themes. Your preference is persisted in local storage.
      </Typography>
    </Paper>
  </Box>
);

/** About tab - brand mark (always visible) + org attribution + build info. */
const AboutTab: React.FC = () => {
  const { profile } = useOrganization();
  const { aboutRows } = useExtensions();
  return (
    <Box>
      <Typography variant="h5" gutterBottom>
        About NETMapper
      </Typography>
      {/* NETMapper hero mark - non-negotiable, always visible per brand rules. */}
      <Box
        sx={{
          display: "flex",
          alignItems: "center",
          gap: 2,
          mb: 3
        }}>
        <BrandMark size={64} data-testid="about-netmapper-logo" />
        <Box>
          {/* Not a page title (the page has "Settings"): a section heading. */}
          <Typography variant="h5" component="p" data-testid="about-netmapper-title">
            NETMapper
          </Typography>
          <Typography variant="body2" sx={{
            color: "text.secondary"
          }}>
            Network discovery and inventory platform
          </Typography>
        </Box>
      </Box>
      {/* Operator attribution - shown only when org name is set. */}
      {profile?.name && (
        <Typography
          variant="body1"
          sx={{ mb: 2 }}
          data-testid="about-operator-line"
        >
          This deployment is operated by <strong>{profile.name}</strong>.
        </Typography>
      )}
      <Paper variant="outlined" sx={{ p: 2, maxWidth: 480 }}>
        <Typography variant="subtitle2" gutterBottom>
          Version
        </Typography>
        <Typography variant="body2" gutterBottom sx={{
          color: "text.secondary"
        }}>
          v0.1.0 - pre-stable. Not yet production-validated.
        </Typography>
        <Divider sx={{ my: 1.5 }} />
        <Typography variant="subtitle2" gutterBottom>
          Website
        </Typography>
        <Typography variant="body2" gutterBottom sx={{
          color: "text.secondary"
        }}>
          <a
            href={WEBSITE_URL}
            target="_blank"
            rel="noopener noreferrer"
          >
            netmapper.nx1xlab.dev
          </a>
        </Typography>
        <Divider sx={{ my: 1.5 }} />
        <Typography variant="subtitle2" gutterBottom>
          Source
        </Typography>
        <Typography variant="body2" gutterBottom sx={{
          color: "text.secondary"
        }}>
          <a
            href="https://github.com/NX1X/NETMapper"
            target="_blank"
            rel="noopener noreferrer"
          >
            github.com/NX1X/NETMapper
          </a>
        </Typography>
        <Divider sx={{ my: 1.5 }} />
        <RelatedProjects />
        <Divider sx={{ my: 1.5 }} />
        <Typography variant="subtitle2" gutterBottom>
          License
        </Typography>
        <Typography variant="body2" gutterBottom sx={{
          color: "text.secondary"
        }} data-testid="about-license-summary">
          NETMapper Core is free software, licensed under the GNU Affero
          General Public License v3.0 (AGPL-3.0-only). It comes with no
          warranty. Use it only on networks you are authorized to scan.
        </Typography>
        {/* Extra rows of enabled extensions. */}
        {aboutRows.map((Row, i) => (
          <Row key={i} />
        ))}
      </Paper>
    </Box>
  );
};

const TABS: TabDef[] = [
  {
    value: 'general',
    label: 'General',
    adminOnly: false,
    section: 'Operational',
    keywords: 'theme version preferences language date format appearance',
    render: () => <GeneralTab />,
  },
  {
    value: 'schedules',
    label: 'Schedules',
    adminOnly: false,
    section: 'Operational',
    keywords: 'scan schedule automatic recurring cron switch timer interval',
    render: () => <Schedules />,
  },
  {
    value: 'alerting',
    label: 'Alerting',
    adminOnly: false,
    section: 'Operational',
    keywords: 'alert notification channel rule webhook slack email teams telegram threshold',
    render: () => <AlertingSettings />,
  },
  {
    value: 'organization',
    label: 'Organization',
    adminOnly: false,
    section: 'Data',
    keywords: 'branding logo name password policy session timeout retention compliance security',
    render: (userRole) => <OrganizationSettingsPage userRole={userRole} />,
  },
  {
    value: 'dhcp-sources',
    label: 'DHCP Sources',
    adminOnly: true,
    section: 'Data',
    keywords: 'dhcp lease kea windows source provider ip address discovery',
    render: () => <DhcpSources />,
  },
  {
    value: 'logs',
    label: 'Logs',
    adminOnly: true,
    section: 'Data',
    keywords: 'log level retention audit debug info warning error syslog',
    render: () => <LogSettings />,
  },
  {
    value: 'ai',
    label: 'AI',
    adminOnly: false,
    // Every AI settings call (provider keys, prompt templates) needs ai:query.
    requires: 'ai:query',
    section: 'Integrations',
    keywords: 'ai api key mcp openai anthropic model prompt template credential',
    render: (userRole) => <AISettings userRole={userRole} />,
  },
  {
    value: 'telemetry',
    label: 'Privacy & Telemetry',
    adminOnly: false,
    section: 'Integrations',
    keywords: 'telemetry privacy stats crash reporting opt-in anonymous data',
    render: (userRole) => <TelemetrySettingsPage userRole={userRole} />,
  },
  {
    value: 'advanced',
    label: 'Advanced',
    adminOnly: true,
    section: 'Admin',
    keywords:
      'advanced env environment variable tuning cooldown rate limit stale ' +
      'retention threshold anomaly reachability probe password policy scheduler ' +
      'session lifetime jwt expiry metrics token prometheus ' +
      'vendor oui ieee mac lookup tables offline upload',
    render: () => <AdvancedSettings />,
  },
  {
    value: 'updates',
    label: 'Updates',
    adminOnly: true,
    section: 'Admin',
    keywords: 'update upgrade new version release notes digest breaking backup',
    render: () => <Updates />,
  },
  {
    value: 'admin',
    label: 'Admin',
    adminOnly: true,
    section: 'Admin',
    keywords: 'admin users roles permissions audit system license activation extensions',
    render: (userRole) => <Admin userRole={userRole} />,
  },
  {
    value: 'help',
    label: 'Help',
    adminOnly: false,
    section: 'Resources',
    keywords: 'help support documentation contact security disclosure feature guide',
    render: () => <Help />,
  },
  {
    value: 'about',
    label: 'About',
    adminOnly: false,
    section: 'Resources',
    keywords: 'about version release notes source license github brand',
    render: () => <AboutTab />,
  },
];

/** Ordered list of sections for rendering subheaders consistently. */
const SECTION_ORDER: SettingsSection[] = [
  'Operational',
  'Data',
  'Integrations',
  'Admin',
  'Resources',
];

const LEFT_NAV_WIDTH = 220;

export const Settings: React.FC<SettingsProps> = ({
  initialTab = 'general',
  hashRouted = false,
  userRole,
}) => {
  const theme = useTheme();
  const isDesktop = useMediaQuery(theme.breakpoints.up('md'));

  const [searchQuery, setSearchQuery] = useState('');

  // Preference-based persistence: persisted value wins on normal navigation;
  // initialTab wins when the caller explicitly hash-routed.
  const { value: persistedTab, setValue: setPersistedTab, loading: prefLoading } = usePreference<SettingsTab>(
    'settings_active_tab',
    initialTab,
  );

  // Apply RBAC filtering first.
  const { can } = usePermissions();
  // Core tabs plus the tabs of enabled extensions. Their `value` is a free
  // string, so it is widened into the SettingsTab union here.
  const { settingsTabs } = useExtensions();
  const allTabs = useMemo(
    () => [...TABS, ...(settingsTabs as unknown as TabDef[])],
    [settingsTabs],
  );
  const rbacTabs = useMemo(
    () =>
      allTabs.filter(
        (t) => (!t.adminOnly || userRole === 'admin') && (!t.requires || can(t.requires)),
      ),
    [allTabs, userRole, can],
  );

  // Apply search filter on top of RBAC.
  const visibleTabs = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return rbacTabs;
    return rbacTabs.filter(
      (t) =>
        t.label.toLowerCase().includes(q) ||
        t.keywords.toLowerCase().includes(q),
    );
  }, [rbacTabs, searchQuery]);

  // `manualTab` stores the user's explicit click choice.
  // null means the user hasn't interacted yet - the displayed tab is
  // derived from the hash route or the persisted preference.
  const [manualTab, setManualTab] = useState<SettingsTab | null>(null);

  // Resolve which tab to display:
  //   1. If the user has manually clicked, use their choice (RBAC-guarded).
  //   2. If hash-routed, use initialTab (RBAC-guarded).
  //   3. Otherwise use the persisted tab (once loaded; RBAC-guarded).
  const effectiveActive: SettingsTab = useMemo(() => {
    const inRbac = (v: SettingsTab) => rbacTabs.some((t) => t.value === v);
    const fallback = rbacTabs[0]?.value ?? 'general';

    let candidate: SettingsTab;
    if (manualTab !== null) {
      candidate = inRbac(manualTab) ? manualTab : fallback;
    } else if (hashRouted) {
      candidate = inRbac(initialTab) ? initialTab : fallback;
    } else if (!prefLoading) {
      candidate = inRbac(persistedTab) ? persistedTab : fallback;
    } else {
      // Preference still loading: render initialTab (RBAC-guarded) as placeholder.
      candidate = inRbac(initialTab) ? initialTab : fallback;
    }

    // If the candidate is filtered out by the search, fall back to first match.
    if (visibleTabs.some((t) => t.value === candidate)) return candidate;
    return visibleTabs[0]?.value ?? candidate;
  }, [manualTab, hashRouted, initialTab, prefLoading, persistedTab, rbacTabs, visibleTabs]);

  const handleTabChange = (newValue: SettingsTab) => {
    setManualTab(newValue);
    void setPersistedTab(newValue);
  };

  const current = allTabs.find((t) => t.value === effectiveActive);

  const searchBar = (
    <TextField
      placeholder="Search settings..."
      size="small"
      value={searchQuery}
      onChange={(e) => setSearchQuery(e.target.value)}
      sx={{ mb: 2, maxWidth: 320 }}
      slotProps={{
        input: {
          startAdornment: (
            <InputAdornment position="start">
              <SearchIcon fontSize="small" />
            </InputAdornment>
          ),
        },

        htmlInput: { 'data-testid': 'settings-search' }
      }} />
  );

  const emptySearchState = (
    <Box sx={{ px: 2, py: 1 }}>
      <Typography variant="body2" sx={{
        color: "text.secondary"
      }}>
        No settings match &ldquo;{searchQuery}&rdquo;.
      </Typography>
      <Button size="small" onClick={() => setSearchQuery('')} sx={{ mt: 0.5 }}>
        Clear
      </Button>
    </Box>
  );

  if (isDesktop) {
    // Group visible tabs by section for the desktop left-nav.
    const sectionGroups = SECTION_ORDER.map((section) => ({
      section,
      tabs: visibleTabs.filter((t) => t.section === section),
    })).filter((g) => g.tabs.length > 0);

    return (
      <Box>
        <Typography variant="h4" component="h1" sx={{
          mb: 1
        }}>
          Settings
        </Typography>
        <Typography
          variant="body2"
          sx={{
            color: "text.secondary",
            mb: 2
          }}>
          Configuration and management surfaces, grouped in one place.
        </Typography>
        {searchBar}
        <Grid container spacing={0} sx={{ minHeight: 520 }}>
          {/* Left nav */}
          <Grid
            size={{ xs: 12, md: 'auto' }}
            sx={{ width: LEFT_NAV_WIDTH, flexShrink: 0 }}
          >
            <Paper
              sx={{
                height: '100%',
                borderRadius: { md: '4px 0 0 4px' },
                borderRight: { md: `1px solid ${theme.palette.divider}` },
              }}
              elevation={0}
              variant="outlined"
            >
              {visibleTabs.length === 0 ? (
                emptySearchState
              ) : (
                sectionGroups.map((group) => (
                  <Box key={group.section}>
                    <ListSubheader
                      component="div"
                      disableSticky
                      data-testid={`settings-section-${group.section.toLowerCase()}`}
                      sx={{
                        lineHeight: '32px',
                        fontSize: '0.65rem',
                        fontWeight: 700,
                        letterSpacing: '0.08em',
                        textTransform: 'uppercase',
                        color: 'text.secondary',
                        bgcolor: 'transparent',
                        px: 2,
                        pt: 1,
                      }}
                    >
                      {group.section}
                    </ListSubheader>
                    <Tabs
                      orientation="vertical"
                      value={
                        group.tabs.find((t) => t.value === effectiveActive)
                          ? effectiveActive
                          : false
                      }
                      onChange={(_, v) => handleTabChange(v as SettingsTab)}
                      aria-label={`Settings ${group.section} section`}
                      variant="scrollable"
                      scrollButtons={false}
                      sx={{
                        '& .MuiTab-root': {
                          alignItems: 'flex-start',
                          textAlign: 'left',
                          minWidth: LEFT_NAV_WIDTH,
                        },
                      }}
                    >
                      {group.tabs.map((t) => (
                        <Tab key={t.value} value={t.value} label={t.label} />
                      ))}
                    </Tabs>
                  </Box>
                ))
              )}
            </Paper>
          </Grid>

          {/* Right body */}
          <Grid size="grow" sx={{ minWidth: 0 }}>
            <Paper
              elevation={0}
              variant="outlined"
              sx={{
                p: 3,
                borderRadius: { md: '0 4px 4px 0' },
                borderLeft: { md: 'none' },
                minHeight: 520,
              }}
            >
              {current && current.render(userRole)}
            </Paper>
          </Grid>
        </Grid>
      </Box>
    );
  }

  // Mobile / tablet: horizontal scrollable tabs above the body.
  // Section labels are rendered as non-tab rows between the groups.
  // Because MUI Tabs doesn't support non-Tab children, we render each
  // section as its own Tabs row with a Typography label above it.
  const sectionGroupsMobile = SECTION_ORDER.map((section) => ({
    section,
    tabs: visibleTabs.filter((t) => t.section === section),
  })).filter((g) => g.tabs.length > 0);

  return (
    <Box>
      <Typography variant="h4" component="h1" sx={{
        mb: 1
      }}>
        Settings
      </Typography>
      <Typography
        variant="body2"
        sx={{
          color: "text.secondary",
          mb: 2
        }}>
        Configuration and management surfaces, grouped in one place.
      </Typography>
      {searchBar}
      <Paper sx={{ mb: 2 }}>
        {visibleTabs.length === 0 ? (
          emptySearchState
        ) : (
          sectionGroupsMobile.map((group) => (
            <Box key={group.section}>
              <Typography
                variant="overline"
                data-testid={`settings-section-${group.section.toLowerCase()}`}
                sx={{
                  color: "text.secondary",
                  px: 2,
                  pt: 1,
                  display: 'block',
                  lineHeight: '28px',
                  fontSize: '0.65rem'
                }}>
                {group.section}
              </Typography>
              <Tabs
                value={
                  group.tabs.find((t) => t.value === effectiveActive)
                    ? effectiveActive
                    : false
                }
                onChange={(_, v) => handleTabChange(v as SettingsTab)}
                aria-label={`Settings ${group.section} section`}
                variant="scrollable"
                scrollButtons="auto"
              >
                {group.tabs.map((t) => (
                  <Tab key={t.value} value={t.value} label={t.label} />
                ))}
              </Tabs>
            </Box>
          ))
        )}
      </Paper>
      <Box>{current && current.render(userRole)}</Box>
    </Box>
  );
};
