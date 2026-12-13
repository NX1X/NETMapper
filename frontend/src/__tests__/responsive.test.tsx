// Responsive layout tests.
//
// Tests:
//   1. Layout shows the hamburger button when matchMedia is xs (isMobile=true).
//   2. Layout renders Settings nav item.
//   3. Switches renders the card list on xs and not on md.

import { render as rtlRender, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ReactElement } from 'react';
import { ToastProvider } from '../components/ToastProvider';

// Switches.tsx uses useToast (bulk-rotate handler), so wrap
// every render in ToastProvider so the hook resolves.
const render = (ui: ReactElement) => rtlRender(<ToastProvider>{ui}</ToastProvider>);

vi.mock('../hooks/useThemeContext', () => ({
  useThemeContext: () => ({
    mode: 'light' as const,
    toggleTheme: vi.fn(),
  }),
}));

vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => ({ profile: null, loading: false, error: null, refresh: vi.fn() }),
  _resetOrganizationCache: vi.fn(),
  refreshOrganizationProfile: vi.fn(),
}));

// Both Layout and Switches call useMediaQuery from @mui/material/useMediaQuery.
// The mock returns mockIsMobile at render time (closure read), so toggling the
// variable before render() changes isMobile inside the component.
let mockIsMobile = false;
vi.mock('@mui/material/useMediaQuery', () => ({
  default: () => mockIsMobile,
}));

vi.mock('../services/api', () => ({
  switchApi: { getAll: vi.fn().mockResolvedValue([]) },
  switchImportApi: { dryRun: vi.fn(), commit: vi.fn() },
  ApiError: class ApiError extends Error {
    status: number;
    data: unknown;
    constructor(message: string, status: number, data?: unknown) {
      super(message);
      this.name = 'ApiError';
      this.status = status;
      this.data = data;
    }
  },
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn().mockReturnValue({
    data: [],
    loading: false,
    error: null,
    refetch: vi.fn(),
  }),
}));

vi.mock('../hooks/usePageTours', () => ({
  getTourForPage: vi.fn().mockReturnValue([]),
  isTourSeen: vi.fn().mockReturnValue(true),
}));

vi.mock('../components/ContextHelpDrawer', () => ({
  ContextHelpDrawer: () => null,
}));

vi.mock('../components/PageTour', () => ({
  PageTour: () => null,
}));

vi.mock('../components/EmptyState', () => ({
  EmptyState: () => null,
}));

import { Layout } from '../components/Layout';
import { Switches } from '../pages/Switches';
import { usePolling } from '../hooks/usePolling';

const MOCK_SWITCH = {
  id: 1,
  name: 'core-sw-01',
  ip_address: '10.0.0.1',
  device_type: 'cisco_ios',
  username: 'admin',
  port: 22,
  is_active: true,
  last_scan: null,
  auth_method: 'password' as const,
  has_ssh_key: false,
};

afterEach(() => {
  mockIsMobile = false;
  vi.clearAllMocks();
});

describe('Layout responsive - hamburger button', () => {
  it('shows the hamburger (open drawer) button on any viewport', () => {
    // The hamburger button is always in the DOM (display:none on md+).
    // Verify it renders with aria-label "open drawer". jsdom 31+ applies
    // @media rules at its default 1024px width, so the button is display:none
    // here and has no accessible name; match the aria-label directly.
    render(
      <Layout currentPage="dashboard" onNavigate={() => {}}>
        <div>content</div>
      </Layout>
    );
    const hamburger = screen.getByLabelText(/open drawer/i);
    expect(hamburger.tagName).toBe('BUTTON');
    expect(hamburger).toBeInTheDocument();
  });

  it('renders the Settings nav item in the drawer', () => {
    render(
      <Layout currentPage="dashboard" onNavigate={() => {}}>
        <div>content</div>
      </Layout>
    );
    expect(screen.getAllByText('Settings').length).toBeGreaterThan(0);
  });
});

describe('Switches responsive - card stack at xs', () => {
  beforeEach(() => {
    vi.mocked(usePolling).mockReturnValue({
      data: [MOCK_SWITCH],
      loading: false,
      error: null,
      refetch: vi.fn(),
    });
  });

  it('renders the switch card list when isMobile is true', () => {
    mockIsMobile = true;
    render(<Switches scanning={false} handleScan={vi.fn()} />);
    expect(screen.getByTestId('switch-card-list')).toBeInTheDocument();
  });

  it('does NOT render the switch card list when isMobile is false', () => {
    mockIsMobile = false;
    render(<Switches scanning={false} handleScan={vi.fn()} />);
    expect(screen.queryByTestId('switch-card-list')).not.toBeInTheDocument();
  });

  it('card list shows the switch name on mobile', () => {
    mockIsMobile = true;
    render(<Switches scanning={false} handleScan={vi.fn()} />);
    expect(screen.getByText('core-sw-01')).toBeInTheDocument();
  });
});
