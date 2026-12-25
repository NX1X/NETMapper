import { lazy, Suspense, useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { useHashRoute } from './hooks/useHashRoute';
import { Box, CircularProgress, Snackbar, Alert } from '@mui/material';
import { ThemeProvider } from './contexts/ThemeContext';
import { useThemeContext } from './hooks/useThemeContext';
import { Layout } from './components/Layout';
import { Dashboard } from './pages/Dashboard';
import { Login } from './pages/Login';
// Self-service password recovery - pre-auth pages.
import { ForgotPassword } from './pages/ForgotPassword';
import { ResetPassword } from './pages/ResetPassword';
import { ChangePassword } from './pages/ChangePassword';
import { ToastProvider } from './components/ToastProvider';
import { CommandPalette } from './components/CommandPalette';
import { paletteShortcut } from './utils/paletteShortcut';
// SETTINGS_HASH_MAP is static data - import eagerly from the tiny settingsHash
// module so hash routing always works without pulling the full Settings chunk
// into the initial bundle.
import { SETTINGS_HASH_MAP } from './pages/settingsHash';
// 2FA setup page - lazy-loaded since it is infrequently visited.
const Profile = lazy(() =>
  import('./pages/Profile').then((m) => ({ default: m.Profile }))
);
const TwoFactorSetup = lazy(() =>
  import('./pages/TwoFactorSetup').then((m) => ({ default: m.TwoFactorSetup }))
);
// Admin/operator pages - lazy-loaded (infrequently visited).
const RetiredAssets = lazy(() => import('./pages/RetiredAssets'));
const AnomalyResults = lazy(() => import('./pages/AnomalyResults'));
// In-app guides, opened from the "?" hints and the help panel.
const Docs = lazy(() => import('./pages/Docs'));
// Additional pages are lazy-loaded to reduce initial bundle.
const Statistics = lazy(() =>
  import('./pages/Statistics').then((m) => ({ default: m.Statistics }))
);
const Devices = lazy(() =>
  import('./pages/Devices').then((m) => ({ default: m.Devices }))
);
const Switches = lazy(() =>
  import('./pages/Switches').then((m) => ({ default: m.Switches }))
);
const Neighbors = lazy(() =>
  import('./pages/Neighbors').then((m) => ({ default: m.Neighbors }))
);
const Topology = lazy(() =>
  import('./pages/Topology').then((m) => ({ default: m.Topology }))
);
const Alerts = lazy(() =>
  import('./pages/Alerts').then((m) => ({ default: m.Alerts }))
);
const Tools = lazy(() =>
  import('./pages/Tools').then((m) => ({ default: m.Tools }))
);
const Settings = lazy(() =>
  import('./pages/Settings').then((m) => ({ default: m.Settings }))
);
const Dhcp = lazy(() =>
  import('./pages/Dhcp').then((m) => ({ default: m.Dhcp }))
);
const AIChat = lazy(() =>
  import('./pages/AIChat').then((m) => ({ default: m.AIChat }))
);
// Legal page - lazy-loaded.
const LegalDocs = lazy(() => import('./pages/LegalDocs'));
// Scan diff view - lazy-loaded.
const ScanDiff = lazy(() =>
  import('./pages/ScanDiff').then((m) => ({ default: m.ScanDiff }))
);
// Per-switch detail page - lazy-loaded.
const SwitchDetail = lazy(() =>
  import('./pages/SwitchDetail').then((m) => ({ default: m.SwitchDetail }))
);
// One-page inventory report for print and PDF - lazy-loaded.
const InventoryReport = lazy(() =>
  import('./pages/InventoryReport').then((m) => ({ default: m.InventoryReport }))
);
import { authApi, updateCheckApi, welcomeApi, bootstrapApi, legalApi } from './services/api';
import { refreshOrganizationProfile } from './hooks/useOrganization';
import {
  subscribeAuth,
  subscribePermissionError,
} from './services/authStore';
import { useStartScan } from './hooks/useStartScan';
import { useLastVisitTracker } from './hooks/useLastVisit';
import { WelcomeModal } from './components/WelcomeModal';
import { LegalGate } from './components/LegalGate';
import { FirstRunWizard } from './components/FirstRunWizard';
import { LegalAcceptanceModal } from './components/LegalAcceptanceModal';
import type { AuthUser, UpdateCheckResult, LegalDocumentSummary } from './types';
import { canManageSshHostKeys, canRunTools, hasPermission, isAdminUser } from './types';
import { PermissionsProvider } from './components/PermissionsProvider';
import { extensions, sortedGates, type ExtensionContext } from './extensions';

// Shared fallback used by all lazy route Suspense boundaries.
const RouteFallback = () => (
  <Box
    sx={{
      display: "flex",
      justifyContent: "center",
      alignItems: "center",
      p: 4
    }}>
    <CircularProgress />
  </Box>
);

// Shown when a bookmark opens an admin-only page for a non-admin user.
const AdminOnlyNotice = () => (
  <Alert severity="info" data-testid="admin-only-notice">
    This page is for administrators only.
  </Alert>
);

// Inner component so it can call useThemeContext (which must be inside ThemeProvider).
function AppInner() {
  // F3: page is persisted in window.location.hash so Ctrl+R restores the
  // active page. useHashRoute() returns a stable [currentPage, setter] pair
  // with the same signature as useState - callers (Layout, Topology) are
  // unchanged.
  const [currentPage, setCurrentPage] = useHashRoute();
  const [user, setUser] = useState<AuthUser | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [permissionError, setPermissionError] = useState<string | null>(null);
  // Update-check result fetched once on app load (after auth).
  // null = no update available or check not completed yet.
  const [updateCheck, setUpdateCheck] = useState<UpdateCheckResult | null>(null);
  // MAC pre-filter for the DHCP page (set from the Devices DHCP link icon).
  const [dhcpInitialMac, setDhcpInitialMac] = useState<string | undefined>(undefined);
  // Switch id for the per-switch detail page.
  const [switchDetailId, setSwitchDetailId] = useState<number | undefined>(undefined);
  // Welcome modal - shown once on first login when welcome_seen=false.
  const [welcomeOpen, setWelcomeOpen] = useState(false);
  // First-run wizard - shown when the DB-empty heuristic fires
  // (no switches + no devices) AND the user has not previously dismissed it.
  // The welcome modal supersedes the wizard; the wizard fires only after the
  // welcome modal has been closed or was already dismissed.
  const [firstRunOpen, setFirstRunOpen] = useState(false);
  // Command palette state
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  // Pending legal docs - fetched after auth (not in degraded mode).
  const [pendingLegal, setPendingLegal] = useState<LegalDocumentSummary[]>([]);
  const [legalModalOpen, setLegalModalOpen] = useState(false);

  const { toggleTheme } = useThemeContext();

  // C2: With cookie-based auth the client cannot peek at the access_token
  // (it is HttpOnly). We always ask the server via /auth/me to resolve the
  // current user. A 200 means the session cookie is valid; a 401 means
  // logged-out (or expired). The api.ts interceptor fires notifyAuthChanged
  // on 401, which the subscription below also catches for mid-session expiry.
  const loadUser = useCallback(async () => {
    try {
      const me = await authApi.me();
      setUser(me);
      // Re-fetch org profile now that we're authenticated.
      // On first app load before login the fetch cached null (401); this
      // re-fetches so the AppBar branding and theme get the real org data.
      refreshOrganizationProfile();
      // Fire the update-check once after successful auth.
      // ONE check per app load; the backend re-caches daily.
      try {
        const uc = await updateCheckApi.get();
        if (uc && uc.is_newer) {
          setUpdateCheck(uc);
        }
      } catch (err) {
        // Non-fatal for the auth flow, but surface it so future silent
        // failures are visible when debugging.
        console.error('loadUser: updateCheckApi.get() failed:', err);
      }

      // Check welcome-seen status once per load. If the user
      // hasn't seen the onboarding modal yet, open it now.
      let welcomeSeen = false;
      try {
        const ws = await welcomeApi.status();
        if (!ws.welcome_seen) {
          setWelcomeOpen(true);
        } else {
          welcomeSeen = true;
        }
      } catch (err) {
        console.error('loadUser: welcomeApi.status() failed:', err);
        welcomeSeen = true; // treat as seen so wizard can proceed
      }

      // Fetch pending legal docs. Non-fatal: an edition gate from a
      // plugin may make the backend refuse
      // this call, in which case that gate is what the user sees.
      try {
        const pending = await legalApi.pending();
        setPendingLegal(pending);
        if (pending.length > 0) {
          setLegalModalOpen(true);
        }
      } catch (err) {
        console.error('loadUser: legalApi.pending() failed:', err);
      }

      // First-run wizard heuristic. Fire only when:
      //   - The welcome modal was already dismissed (welcomeSeen=true), so
      //     the wizard is the NEXT step rather than a simultaneous overlay.
      //   - The user has not dismissed the wizard via localStorage key.
      //   - The DB-empty heuristic: no switches exist.
      if (welcomeSeen) {
        const dismissed = (() => {
          try {
            return localStorage.getItem('netmapper.first_run_dismissed') === '1';
          } catch {
            return false;
          }
        })();
        if (!dismissed) {
          try {
            const bs = await bootstrapApi.getStatus();
            // The wizard's first job is adding a switch, so a user without
            // switches:write never gets it (the checklist explains instead).
            if (!bs.has_switch && hasPermission(me, 'switches:write')) {
              setFirstRunOpen(true);
            }
          } catch {
            // Non-fatal - skip wizard on API error.
          }
        }
      }
    } catch {
      // 401 from api.ts already called notifyAuthChanged; just clear the user.
      setUser(null);
    } finally {
      setAuthChecked(true);
    }
  }, []);

  useEffect(() => {
    loadUser();
  }, [loadUser]);

  // React to forced logout (401 interceptor fires notifyAuthChanged, which
  // calls every subscriber registered here).
  useEffect(() => {
    const unsubscribe = subscribeAuth(() => {
      setUser(null);
    });
    return unsubscribe;
  }, []);

  // Surface non-fatal 403 permission errors without logging out.
  useEffect(() => {
    const unsubscribe = subscribePermissionError((message) => {
      setPermissionError(message);
    });
    return unsubscribe;
  }, []);

  // Ctrl+K / Cmd+K opens the command palette (only when logged in).
  useEffect(() => {
    if (!user) return;
    // "/" opens it too when the focus is not in a text field.
    const handleKeyDown = (e: KeyboardEvent) => {
      const shortcut = paletteShortcut(e);
      if (!shortcut) return;
      e.preventDefault();
      setCommandPaletteOpen((prev) => (shortcut === 'toggle' ? !prev : true));
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [user]);

  const handleLogout = async () => {
    // authApi.logout POSTs to /auth/logout (backend revokes jti + clears
    // cookies) then calls notifyAuthChanged so the subscribeAuth listener
    // above sets user to null.
    await authApi.logout();
    setUser(null);
  };

  // Context handed to every edition extension point (pages, gates, AppBar
  // widgets, palette commands). Null until a user is authenticated.
  const extensionContext = useMemo<ExtensionContext | null>(
    () =>
      user
        ? {
            username: user.username,
            userRole: user.role,
            currentPage,
            navigate: setCurrentPage,
            reload: loadUser,
          }
        : null,
    [user, currentPage, setCurrentPage, loadUser]
  );

  // "New since your last visit": record the visit while signed in.
  useLastVisitTracker(Boolean(user) && !user?.must_change_password);

  // F9: single canonical useStartScan instance lifted to App level.
  // Dashboard and Switches receive handleScan + scanning through props so
  // there is only one polling loop regardless of which page is active.
  // The snackbar and progress chip are rendered here (above the page router)
  // so they remain visible when the user navigates between pages mid-scan.
  const {
    scanning,
    progress: scanProgress,
    handleScan,
    snackbar: scanSnackbar,
    closeSnackbar: closeScanSnackbar,
  } = useStartScan();

  const renderPage = () => {
    switch (currentPage) {
      case 'dashboard':
        return (
          <Dashboard
            scanning={scanning}
            handleScan={handleScan}
            userRole={user?.role}
            onNavigate={setCurrentPage}
            tourBlocked={welcomeOpen || firstRunOpen}
          />
        );
      case 'statistics':
        return (
          <Suspense fallback={<RouteFallback />}>
            <Statistics />
          </Suspense>
        );
      case 'devices':
        return (
          <Suspense fallback={<RouteFallback />}>
            <Devices
              onNavigate={(page, params) => {
                if (page === 'dhcp' && params?.mac) {
                  setDhcpInitialMac(params.mac);
                }
                setCurrentPage(page);
              }}
            />
          </Suspense>
        );
      case 'switches':
        return (
          <Suspense fallback={<RouteFallback />}>
            <Switches
              scanning={scanning}
              handleScan={handleScan}
              onNavigateToDetail={(id) => {
                setSwitchDetailId(id);
                setCurrentPage('switch-detail');
              }}
              canManageSshHostKeys={canManageSshHostKeys(user)}
            />
          </Suspense>
        );
      case 'switch-detail':
        if (switchDetailId == null) {
          return null;
        }
        return (
          <Suspense fallback={<RouteFallback />}>
            <SwitchDetail
              switchId={switchDetailId}
              onBack={() => setCurrentPage('switches')}
              onNavigate={setCurrentPage}
              onEdit={() => {
                // Edit dialog is self-contained in Switches; navigate back there.
                setCurrentPage('switches');
              }}
              handleScan={handleScan}
              scanning={scanning}
              canManageSshHostKeys={canManageSshHostKeys(user)}
            />
          </Suspense>
        );
      case 'neighbors':
        return (
          <Suspense fallback={<RouteFallback />}>
            <Neighbors />
          </Suspense>
        );
      case 'topology':
        return (
          <Suspense fallback={<RouteFallback />}>
            <Topology onNavigate={setCurrentPage} />
          </Suspense>
        );
      case 'alerts':
        return (
          <Suspense fallback={<RouteFallback />}>
            <Alerts />
          </Suspense>
        );
      case 'inventory-report':
        return (
          <Suspense fallback={<RouteFallback />}>
            <InventoryReport onBack={() => setCurrentPage('dashboard')} />
          </Suspense>
        );
      case 'tools':
        // Without tools:run every /tools route answers 403, so the page is
        // not offered (a bookmark lands on this notice instead).
        if (!canRunTools(user)) {
          return (
            <Alert severity="info" data-testid="tools-not-permitted">
              Your role does not include the network tools. Ask an
              administrator for the tools:run permission.
            </Alert>
          );
        }
        return (
          <Suspense fallback={<RouteFallback />}>
            <Tools />
          </Suspense>
        );
      // Settings is the home for what used to be five
      // separate top-level pages (schedules / alerting-settings /
      // log-settings / admin / help). Each legacy hash still resolves
      // here, opening the right sub-tab so bookmarks don't break.
      case 'settings':
      case 'organization':
      case 'schedules':
      case 'alerting-settings':
      case 'log-settings':
      case 'dhcp-sources':
      case 'ai-settings':
      case 'telemetry-settings':
      case 'admin':
      case 'help':
        return (
          <Suspense fallback={<RouteFallback />}>
            <Settings
              initialTab={SETTINGS_HASH_MAP[currentPage] || 'general'}
              hashRouted={currentPage !== 'settings'}
              userRole={user?.role}
            />
          </Suspense>
        );
      // DHCP page
      case 'dhcp':
        return (
          <Suspense fallback={<RouteFallback />}>
            <Dhcp userRole={user?.role} initialMac={dhcpInitialMac} />
          </Suspense>
        );
      // AI Chat
      case 'ai-chat':
        // Without ai:query every AI call answers 403 (bookmark lands here).
        if (!hasPermission(user, 'ai:query')) {
          return (
            <Alert severity="info" data-testid="ai-chat-not-permitted">
              Your role does not include AI Chat. Ask an administrator for
              the ai:query permission.
            </Alert>
          );
        }
        return (
          <Suspense fallback={<RouteFallback />}>
            <AIChat />
          </Suspense>
        );
      // 2FA setup page (lazy-loaded)
      case 'two-factor':
        return (
          <Suspense fallback={<RouteFallback />}>
            <TwoFactorSetup />
          </Suspense>
        );
      // Self-service Profile page
      case 'profile':
        return (
          <Suspense fallback={<RouteFallback />}>
            <Profile />
          </Suspense>
        );
      // Retired Assets (admin-only)
      case 'retired-assets':
        if (!isAdminUser(user)) return <AdminOnlyNotice />;
        return (
          <Suspense fallback={<RouteFallback />}>
            <RetiredAssets />
          </Suspense>
        );
      // Anomaly Results (admin-only)
      case 'anomaly-results':
        if (!isAdminUser(user)) return <AdminOnlyNotice />;
        return (
          <Suspense fallback={<RouteFallback />}>
            <AnomalyResults />
          </Suspense>
        );
      // Legal docs (all authenticated users)
      case 'legal':
        return (
          <Suspense fallback={<RouteFallback />}>
            <LegalDocs userRole={user?.role} />
          </Suspense>
        );
      // Scan diff view
      case 'scan-diff':
        return (
          <Suspense fallback={<RouteFallback />}>
            <ScanDiff />
          </Suspense>
        );
      // In-app guides (all signed-in users; the guides are public).
      case 'docs':
        return (
          <Suspense fallback={<RouteFallback />}>
            <Docs />
          </Suspense>
        );
      default: {
        // Pages contributed by an edition module (none in NETMapper Core).
        const extPage = extensions.pages.find((p) => p.id === currentPage);
        if (extPage && extensionContext) {
          return (
            <Suspense fallback={<RouteFallback />}>
              {extPage.render(extensionContext)}
            </Suspense>
          );
        }
        return (
          <Dashboard
            scanning={scanning}
            handleScan={handleScan}
            userRole={user?.role}
            onNavigate={setCurrentPage}
            tourBlocked={welcomeOpen || firstRunOpen}
          />
        );
      }
    }
  };

  const renderContent = () => {
    if (!authChecked) {
      return (
        <Box
          sx={{
            minHeight: '100vh',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
          }}
        >
          <CircularProgress />
        </Box>
      );
    }

    if (!user) {
      // Allow the two password-recovery pages to render without auth.
      // These are allow-listed by the backend LicenseMiddleware (/auth/* prefix)
      // so they work in degraded mode too.
      if (currentPage === 'auth/forgot-password') {
        return <ForgotPassword onNavigate={setCurrentPage} />;
      }
      if (currentPage === 'auth/reset-password') {
        return <ResetPassword onNavigate={setCurrentPage} />;
      }
      return <Login onAuthenticated={loadUser} onNavigate={setCurrentPage} />;
    }

    // T21 / C4 force-rotation gate: when the resolved user has
    // must_change_password=true the backend 403s every endpoint except
    // /auth/me, /auth/change-password, /auth/login, /auth/login/json,
    // and /auth/logout. We mirror that here by hiding the rest of the
    // SPA until the user clears the flag (via the ChangePassword form,
    // which re-fetches /auth/me on success so this branch falls through).
    if (user.must_change_password) {
      return (
        <ChangePassword
          username={user.username}
          onPasswordChanged={loadUser}
          onLogout={handleLogout}
        />
      );
    }

    // Edition gates registered by plugins wrap everything
    // below. Lowest priority is outermost and decides first; a gate renders
    // its children to let the app through. NETMapper Core registers none.
    const withGates = (inner: ReactNode): ReactNode =>
      extensionContext
        ? sortedGates.reduceRight<ReactNode>(
            (acc, g) => (
              <g.Gate key={g.id} ctx={extensionContext}>
                {acc}
              </g.Gate>
            ),
            inner
          )
        : inner;

    // Legal acceptance gate. If there are pending legal docs,
    // show a blocking modal before the rest of the SPA renders. The modal
    // is non-dismissable - the user must accept before proceeding.
    if (legalModalOpen && pendingLegal.length > 0) {
      return withGates(
        <>
          <LegalAcceptanceModal
            open={legalModalOpen}
            onAccepted={() => {
              setPendingLegal([]);
              setLegalModalOpen(false);
            }}
          />
        </>
      );
    }

    // PermissionsProvider lets pages hide actions the user cannot run
    // (usePermissions). Display only: the API checks every request.
    return withGates(
      <PermissionsProvider user={user}>
        <CommandPalette
          open={commandPaletteOpen}
          onClose={() => setCommandPaletteOpen(false)}
          onNavigate={setCurrentPage}
          onTriggerScan={handleScan}
          onToggleTheme={toggleTheme}
          onLogout={handleLogout}
          userRole={user.role}
          username={user.username}
          onOpenSwitch={(id) => {
            setSwitchDetailId(id);
            setCurrentPage('switch-detail');
          }}
          extensionContext={extensionContext ?? undefined}
          canRunTools={canRunTools(user)}
        />
        <Layout
          currentPage={currentPage}
          onNavigate={setCurrentPage}
          username={user.username}
          userRole={user.role}
          onLogout={handleLogout}
          scanProgress={scanProgress}
          updateCheck={updateCheck}
          extensionContext={extensionContext ?? undefined}
          canRunTools={canRunTools(user)}
        >
          {renderPage()}
        </Layout>
        {/* Onboarding welcome modal - shown once per user until dismissed */}
        <WelcomeModal
          open={welcomeOpen}
          onClose={() => setWelcomeOpen(false)}
          onNavigate={setCurrentPage}
        />
        {/* First-run wizard - shown when DB is empty and welcome
            modal is not active. WelcomeModal supersedes; wizard fires next. */}
        <FirstRunWizard
          open={firstRunOpen && !welcomeOpen}
          onClose={() => setFirstRunOpen(false)}
        />
        {/* Legal-acceptance gate. Blocks the SPA until every active
            LegalDocument has been accepted at its current version.
            Administrators publish their own documents; the gate is inert
            until one is published. The !user branch above returned
            early, so the user is always signed in here. */}
        <LegalGate authenticated />
      </PermissionsProvider>
    );
  };

  return (
    <>
      {renderContent()}
      {/* Global scan snackbar - visible on all pages since it lives above the router. */}
      <Snackbar
        open={scanSnackbar.open}
        autoHideDuration={scanSnackbar.severity === 'info' ? null : 6000}
        onClose={closeScanSnackbar}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'left' }}
      >
        <Alert
          onClose={closeScanSnackbar}
          severity={scanSnackbar.severity}
          sx={{ width: '100%' }}
        >
          {scanSnackbar.message}
        </Alert>
      </Snackbar>
      <Snackbar
        open={permissionError !== null}
        autoHideDuration={6000}
        onClose={() => setPermissionError(null)}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }}
      >
        <Alert
          onClose={() => setPermissionError(null)}
          severity="warning"
          sx={{ width: '100%' }}
        >
          {permissionError}
        </Alert>
      </Snackbar>
    </>
  );
}

function App() {
  return (
    <ThemeProvider>
      <ToastProvider>
        <AppInner />
      </ToastProvider>
    </ThemeProvider>
  );
}

export default App;
