// Login page - Forgot password link tests.
//
// Tests:
//   1. "Forgot password?" link is present in the password form.
//   2. Clicking the link calls onNavigate with 'auth/forgot-password'.

import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => ({ profile: null, loading: false, error: null, refresh: vi.fn() }),
  _resetOrganizationCache: vi.fn(),
  refreshOrganizationProfile: vi.fn(),
}));

vi.mock('../services/api', () => ({
  authApi: {
    login: vi.fn().mockResolvedValue({ access_token: 'tok', token_type: 'bearer' }),
    // Bootstrap-status probe on Login mount.
    getBootstrapStatus: vi.fn().mockResolvedValue({ needs_bootstrap: false }),
    bootstrapFirstAdmin: vi.fn(),
  },
  totpLoginApi: {
    complete: vi.fn(),
  },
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

import { Login } from '../pages/Login';

describe('<Login /> - Forgot password link', () => {
  const mockAuthenticated = vi.fn();
  const mockNavigate = vi.fn();

  beforeEach(() => {
    mockAuthenticated.mockReset();
    mockNavigate.mockReset();
  });

  it('renders the "Forgot password?" link', async () => {
    render(<Login onAuthenticated={mockAuthenticated} onNavigate={mockNavigate} />);
    // The link lives inside the login-form panel which only renders
    // after the bootstrap-status probe resolves.
    const link = await screen.findByTestId('forgot-password-link');
    expect(link).toBeInTheDocument();
    expect(link).toHaveTextContent('Forgot password?');
  });

  it('clicking the link calls onNavigate with auth/forgot-password', async () => {
    render(<Login onAuthenticated={mockAuthenticated} onNavigate={mockNavigate} />);
    const link = await screen.findByTestId('forgot-password-link');
    fireEvent.click(link);
    await waitFor(() =>
      expect(mockNavigate).toHaveBeenCalledWith('auth/forgot-password')
    );
  });
});
