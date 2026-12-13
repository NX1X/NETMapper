// Tests for the AI suggest-action toggle in OrganizationSettings.
//
// Coverage:
//   1. Renders the AI capabilities accordion.
//   2. Renders the info alert explaining recommendation blocks.
//   3. The switch starts in the "off" state when org.ai_suggest_action_enabled is false.
//   4. Toggling the switch calls organizationApi.update with { ai_suggest_action_enabled: true }.
//   5. A success toast is shown when the API call succeeds.
//   6. An error toast is shown when the API call fails.
//   7. The switch is disabled for non-admin users.

import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { OrganizationProfile } from '../types';

// ---------------------------------------------------------------------------
// Hoisted mocks
// ---------------------------------------------------------------------------

const { mockOrganizationGet, mockOrganizationUpdate, mockPushToast } = vi.hoisted(
  () => ({
    mockOrganizationGet: vi.fn(),
    mockOrganizationUpdate: vi.fn(),
    mockPushToast: vi.fn(),
  }),
);

vi.mock('../services/api', () => ({
  organizationApi: {
    get: mockOrganizationGet,
    update: mockOrganizationUpdate,
    uploadLogo: vi.fn(),
    clearLogo: vi.fn(),
  },
  orgWebhookSecretApi: {
    revokePrevious: vi.fn(),
  },
}));

vi.mock('../hooks/useToast', () => ({
  useToast: () => mockPushToast,
}));

// useOrganization is backed by a singleton cache; mock it so we can
// control the profile data returned to the component.
const { mockUseOrganization } = vi.hoisted(() => ({
  mockUseOrganization: vi.fn(),
}));

vi.mock('../hooks/useOrganization', () => ({
  useOrganization: mockUseOrganization,
}));

import OrganizationSettingsPage from './OrganizationSettings';

afterEach(() => {
  vi.clearAllMocks();
});

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const BASE_PROFILE: OrganizationProfile & { ai_suggest_action_enabled?: boolean } = {
  name: 'Test Org',
  support_email: null,
  support_url: null,
  address: null,
  timezone: null,
  locale: 'en-US',
  accent_color: '#1976d2',
  logo_url: null,
  updated_at: null,
  ai_suggest_action_enabled: false,
};

function setupHook(profile: typeof BASE_PROFILE | null = BASE_PROFILE) {
  mockUseOrganization.mockReturnValue({
    profile,
    loading: false,
    error: null,
    refresh: vi.fn(),
  });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('OrganizationSettings - AI suggest-action toggle', () => {
  it('renders the AI capabilities accordion', () => {
    setupHook();
    render(<OrganizationSettingsPage userRole="admin" />);

    expect(screen.getByTestId('ai-capabilities-accordion-summary')).toBeInTheDocument();
    expect(screen.getByText(/AI capabilities/i)).toBeInTheDocument();
  });

  it('renders the info alert explaining recommendation blocks', async () => {
    const user = userEvent.setup();
    setupHook();
    render(<OrganizationSettingsPage userRole="admin" />);

    // Expand the AI capabilities accordion
    await user.click(screen.getByTestId('ai-capabilities-accordion-summary'));

    await waitFor(() => {
      expect(screen.getByTestId('ai-suggest-info-alert')).toBeInTheDocument();
    });
    expect(screen.getByTestId('ai-suggest-info-alert')).toHaveTextContent(
      'recommendation',
    );
  });

  it('switch starts in off state when ai_suggest_action_enabled is false', async () => {
    const user = userEvent.setup();
    setupHook({ ...BASE_PROFILE, ai_suggest_action_enabled: false });
    render(<OrganizationSettingsPage userRole="admin" />);

    // Expand the AI capabilities accordion
    await user.click(screen.getByTestId('ai-capabilities-accordion-summary'));

    // Wait for accordion content; MUI Switch wraps an <input> with data-testid
    // available via the inputProps. Use the label text to find the FormControlLabel
    // and then grab the input within its wrapper.
    await waitFor(() => {
      expect(screen.getByTestId('ai-suggest-action-box')).toBeInTheDocument();
    });

    // Find the input inside the switch box.
    const switchBox = screen.getByTestId('ai-suggest-action-box');
    const input = switchBox.querySelector('input[type="checkbox"]');
    expect(input).not.toBeNull();
    expect(input).not.toBeChecked();
  });

  it('switch starts in on state when ai_suggest_action_enabled is true', async () => {
    const user = userEvent.setup();
    setupHook({ ...BASE_PROFILE, ai_suggest_action_enabled: true });
    render(<OrganizationSettingsPage userRole="admin" />);

    await user.click(screen.getByTestId('ai-capabilities-accordion-summary'));

    await waitFor(() => {
      expect(screen.getByTestId('ai-suggest-action-box')).toBeInTheDocument();
    });

    const switchBox = screen.getByTestId('ai-suggest-action-box');
    const input = switchBox.querySelector('input[type="checkbox"]');
    expect(input).not.toBeNull();
    expect(input).toBeChecked();
  });

  it('toggling ON calls organizationApi.update with ai_suggest_action_enabled: true', async () => {
    const user = userEvent.setup();
    mockOrganizationUpdate.mockResolvedValue({ ...BASE_PROFILE, ai_suggest_action_enabled: true });
    setupHook({ ...BASE_PROFILE, ai_suggest_action_enabled: false });

    render(<OrganizationSettingsPage userRole="admin" />);

    await user.click(screen.getByTestId('ai-capabilities-accordion-summary'));

    await waitFor(() => {
      expect(screen.getByTestId('ai-suggest-action-box')).toBeInTheDocument();
    });

    const switchBox = screen.getByTestId('ai-suggest-action-box');
    const input = switchBox.querySelector('input[type="checkbox"]') as HTMLInputElement;
    await user.click(input);

    await waitFor(() => {
      expect(mockOrganizationUpdate).toHaveBeenCalledWith(
        expect.objectContaining({ ai_suggest_action_enabled: true }),
      );
    });
  });

  it('shows a success toast when the API call succeeds', async () => {
    const user = userEvent.setup();
    mockOrganizationUpdate.mockResolvedValue({ ...BASE_PROFILE, ai_suggest_action_enabled: true });
    setupHook({ ...BASE_PROFILE, ai_suggest_action_enabled: false });

    render(<OrganizationSettingsPage userRole="admin" />);

    await user.click(screen.getByTestId('ai-capabilities-accordion-summary'));

    await waitFor(() => {
      expect(screen.getByTestId('ai-suggest-action-box')).toBeInTheDocument();
    });

    const switchBox = screen.getByTestId('ai-suggest-action-box');
    const input = switchBox.querySelector('input[type="checkbox"]') as HTMLInputElement;
    await user.click(input);

    await waitFor(() => {
      expect(mockPushToast).toHaveBeenCalledWith(
        expect.stringContaining('enabled'),
        'success',
      );
    });
  });

  it('shows an error toast when the API call fails', async () => {
    const user = userEvent.setup();
    mockOrganizationUpdate.mockRejectedValue(new Error('Server error'));
    setupHook({ ...BASE_PROFILE, ai_suggest_action_enabled: false });

    render(<OrganizationSettingsPage userRole="admin" />);

    await user.click(screen.getByTestId('ai-capabilities-accordion-summary'));

    await waitFor(() => {
      expect(screen.getByTestId('ai-suggest-action-box')).toBeInTheDocument();
    });

    const switchBox = screen.getByTestId('ai-suggest-action-box');
    const input = switchBox.querySelector('input[type="checkbox"]') as HTMLInputElement;
    await user.click(input);

    await waitFor(() => {
      expect(mockPushToast).toHaveBeenCalledWith(
        expect.stringContaining('Server error'),
        'error',
      );
    });
  });

  it('the switch is disabled for non-admin users', async () => {
    const user = userEvent.setup();
    setupHook(BASE_PROFILE);

    render(<OrganizationSettingsPage userRole="viewer" />);

    await user.click(screen.getByTestId('ai-capabilities-accordion-summary'));

    await waitFor(() => {
      expect(screen.getByTestId('ai-suggest-action-box')).toBeInTheDocument();
    });

    const switchBox = screen.getByTestId('ai-suggest-action-box');
    const input = switchBox.querySelector('input[type="checkbox"]');
    expect(input).not.toBeNull();
    expect(input).toBeDisabled();
  });
});
