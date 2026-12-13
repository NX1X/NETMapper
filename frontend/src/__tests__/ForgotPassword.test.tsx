// ForgotPassword page tests.
//
// Tests:
//   1. Renders the form fields.
//   2. Submit calls authApi.forgotPassword with the entered value.
//   3. Success card replaces the form after submit (regardless of API result).
//   4. "Back to sign in" link is visible before submit.
//   5. "Back to login" footer link navigates on success card.
//   6. 429 error shows rate-limit message (form stays visible).
//   7. Generic error shows message without replacing the form.
//   8. Submit button is disabled when the input is empty.

import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => ({ profile: null, loading: false, error: null, refresh: vi.fn() }),
  _resetOrganizationCache: vi.fn(),
  refreshOrganizationProfile: vi.fn(),
}));

// Use vi.hoisted so the class is available inside the vi.mock factory (which
// is hoisted by Vitest before import statements are executed).
const { FakeApiError, mockForgotPassword } = vi.hoisted(() => {
  class FakeApiError extends Error {
    status: number;
    data: unknown;
    constructor(message: string, status: number, data?: unknown) {
      super(message);
      this.name = 'ApiError';
      this.status = status;
      this.data = data;
    }
  }
  return { FakeApiError, mockForgotPassword: vi.fn() };
});

vi.mock('../services/api', () => ({
  authApi: {
    forgotPassword: (...args: unknown[]) => mockForgotPassword(...args),
  },
  ApiError: FakeApiError,
}));

import { ForgotPassword } from '../pages/ForgotPassword';

describe('<ForgotPassword />', () => {
  const mockNavigate = vi.fn();

  beforeEach(() => {
    mockForgotPassword.mockReset();
    mockNavigate.mockReset();
  });

  it('renders the username/email input and submit button', () => {
    render(<ForgotPassword onNavigate={mockNavigate} />);
    expect(screen.getByTestId('username-or-email-field')).toBeInTheDocument();
    expect(screen.getByTestId('submit-button')).toBeInTheDocument();
  });

  it('submit button is disabled when the field is empty', () => {
    render(<ForgotPassword onNavigate={mockNavigate} />);
    const btn = screen.getByTestId('submit-button');
    expect(btn).toBeDisabled();
  });

  it('calls authApi.forgotPassword with the entered value', async () => {
    mockForgotPassword.mockResolvedValue(undefined);
    render(<ForgotPassword onNavigate={mockNavigate} />);
    const input = screen.getByTestId('username-or-email-field').querySelector('input')!;
    fireEvent.change(input, { target: { value: 'alice@example.com' } });
    fireEvent.click(screen.getByTestId('submit-button'));
    await waitFor(() => expect(mockForgotPassword).toHaveBeenCalledWith('alice@example.com'));
  });

  it('success card replaces the form after a successful submit', async () => {
    mockForgotPassword.mockResolvedValue(undefined);
    render(<ForgotPassword onNavigate={mockNavigate} />);
    const input = screen.getByTestId('username-or-email-field').querySelector('input')!;
    fireEvent.change(input, { target: { value: 'bob' } });
    fireEvent.click(screen.getByTestId('submit-button'));
    await waitFor(() => expect(screen.getByTestId('success-card')).toBeInTheDocument());
    expect(screen.queryByTestId('username-or-email-field')).not.toBeInTheDocument();
  });

  it('success card contains the inbox message', async () => {
    mockForgotPassword.mockResolvedValue(undefined);
    render(<ForgotPassword onNavigate={mockNavigate} />);
    const input = screen.getByTestId('username-or-email-field').querySelector('input')!;
    fireEvent.change(input, { target: { value: 'bob' } });
    fireEvent.click(screen.getByTestId('submit-button'));
    await waitFor(() => screen.getByTestId('success-card'));
    // text appears in both the card heading and the body paragraph
    expect(screen.getAllByText(/check your inbox/i).length).toBeGreaterThan(0);
  });

  it('"Back to sign in" link on success card calls onNavigate with login', async () => {
    mockForgotPassword.mockResolvedValue(undefined);
    render(<ForgotPassword onNavigate={mockNavigate} />);
    const input = screen.getByTestId('username-or-email-field').querySelector('input')!;
    fireEvent.change(input, { target: { value: 'bob' } });
    fireEvent.click(screen.getByTestId('submit-button'));
    await waitFor(() => screen.getByTestId('success-card'));
    fireEvent.click(screen.getByTestId('back-to-login'));
    expect(mockNavigate).toHaveBeenCalledWith('login');
  });

  it('shows rate-limit error message on 429 without replacing form', async () => {
    mockForgotPassword.mockRejectedValue(new FakeApiError('rate limited', 429));
    render(<ForgotPassword onNavigate={mockNavigate} />);
    const input = screen.getByTestId('username-or-email-field').querySelector('input')!;
    fireEvent.change(input, { target: { value: 'alice' } });
    fireEvent.click(screen.getByTestId('submit-button'));
    await waitFor(() => screen.getByText(/Too many requests/i));
    // Form is still visible.
    expect(screen.getByTestId('username-or-email-field')).toBeInTheDocument();
  });

  it('shows error message on generic error without replacing form', async () => {
    mockForgotPassword.mockRejectedValue(new Error('network error'));
    render(<ForgotPassword onNavigate={mockNavigate} />);
    const input = screen.getByTestId('username-or-email-field').querySelector('input')!;
    fireEvent.change(input, { target: { value: 'alice' } });
    fireEvent.click(screen.getByTestId('submit-button'));
    await waitFor(() => screen.getByText(/network error/i));
    expect(screen.getByTestId('username-or-email-field')).toBeInTheDocument();
  });

  it('footer "Back to sign in" link is present before submit', () => {
    render(<ForgotPassword onNavigate={mockNavigate} />);
    expect(screen.getByTestId('back-to-login-footer')).toBeInTheDocument();
  });

  it('Powered by NETMapper mark is visible', () => {
    render(<ForgotPassword onNavigate={mockNavigate} />);
    expect(screen.getByTestId('powered-by-netmapper')).toBeInTheDocument();
  });
});
