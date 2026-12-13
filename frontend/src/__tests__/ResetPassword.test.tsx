// ResetPassword page tests.
//
// Tests:
//   1. Shows spinner while validating the token.
//   2. Invalid token shows the invalid-link card.
//   3. Valid token shows the reset form with the username.
//   4. Password mismatch shows a client-side error.
//   5. 422 with violations[] renders each violation as a list item.
//   6. 200 success shows the success card.
//   7. 429 shows rate-limit message.
//   8. "Request a new link" button navigates to forgot-password.
//   9. "Sign in" button on success card navigates to login.
//  10. "Back to sign in" footer link navigates to login.

import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => ({ profile: null, loading: false, error: null, refresh: vi.fn() }),
  _resetOrganizationCache: vi.fn(),
  refreshOrganizationProfile: vi.fn(),
}));

// vi.hoisted ensures FakeApiError is available inside the vi.mock factory
// (which is hoisted above import statements by Vitest).
const { FakeApiError, mockValidateToken, mockResetPassword } = vi.hoisted(() => {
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
  return {
    FakeApiError,
    mockValidateToken: vi.fn(),
    mockResetPassword: vi.fn(),
  };
});

vi.mock('../services/api', () => ({
  authApi: {
    validateResetToken: (...args: unknown[]) => mockValidateToken(...args),
    resetPassword: (...args: unknown[]) => mockResetPassword(...args),
  },
  ApiError: FakeApiError,
}));

import { ResetPassword } from '../pages/ResetPassword';

// Helper: set the hash so extractToken() finds the token.
function setHashToken(token: string | null) {
  if (token) {
    window.location.hash = `#/auth/reset-password?token=${token}`;
  } else {
    window.location.hash = '#/auth/reset-password';
  }
}

describe('<ResetPassword />', () => {
  const mockNavigate = vi.fn();

  beforeEach(() => {
    mockValidateToken.mockReset();
    mockResetPassword.mockReset();
    mockNavigate.mockReset();
  });

  it('shows validating spinner on mount', () => {
    mockValidateToken.mockReturnValue(new Promise(() => {})); // never resolves
    setHashToken('valid-token');
    render(<ResetPassword onNavigate={mockNavigate} />);
    expect(screen.getByTestId('validating')).toBeInTheDocument();
  });

  it('shows invalid-card when no token in URL', async () => {
    setHashToken(null);
    render(<ResetPassword onNavigate={mockNavigate} />);
    await waitFor(() => expect(screen.getByTestId('invalid-card')).toBeInTheDocument());
  });

  it('shows invalid-card when token returns 404', async () => {
    setHashToken('bad-token');
    mockValidateToken.mockRejectedValue(new FakeApiError('not found', 404));
    render(<ResetPassword onNavigate={mockNavigate} />);
    await waitFor(() => expect(screen.getByTestId('invalid-card')).toBeInTheDocument());
  });

  it('shows reset form with username when token is valid', async () => {
    setHashToken('good-token');
    mockValidateToken.mockResolvedValue({ username: 'alice' });
    render(<ResetPassword onNavigate={mockNavigate} />);
    await waitFor(() => expect(screen.getByTestId('reset-form')).toBeInTheDocument());
    expect(screen.getByTestId('username-display')).toHaveTextContent('alice');
  });

  it('shows client error when passwords do not match', async () => {
    setHashToken('good-token');
    mockValidateToken.mockResolvedValue({ username: 'alice' });
    render(<ResetPassword onNavigate={mockNavigate} />);
    await waitFor(() => screen.getByTestId('reset-form'));

    const newPw = screen.getByTestId('new-password-field').querySelector('input')!;
    const confirmPw = screen.getByTestId('confirm-password-field').querySelector('input')!;
    fireEvent.change(newPw, { target: { value: 'Password1!' } });
    fireEvent.change(confirmPw, { target: { value: 'DifferentPass2!' } });
    fireEvent.click(screen.getByTestId('submit-button'));

    await waitFor(() => expect(screen.getByTestId('client-error')).toBeInTheDocument());
    expect(screen.getByText(/Passwords do not match/i)).toBeInTheDocument();
    expect(mockResetPassword).not.toHaveBeenCalled();
  });

  it('renders violation list items on 422 response', async () => {
    setHashToken('good-token');
    mockValidateToken.mockResolvedValue({ username: 'alice' });
    mockResetPassword.mockRejectedValue(
      new FakeApiError('policy', 422, {
        detail: { violations: ['Too short', 'No uppercase letter'] },
      })
    );
    render(<ResetPassword onNavigate={mockNavigate} />);
    await waitFor(() => screen.getByTestId('reset-form'));

    const newPw = screen.getByTestId('new-password-field').querySelector('input')!;
    const confirmPw = screen.getByTestId('confirm-password-field').querySelector('input')!;
    fireEvent.change(newPw, { target: { value: 'short' } });
    fireEvent.change(confirmPw, { target: { value: 'short' } });
    fireEvent.click(screen.getByTestId('submit-button'));

    await waitFor(() => screen.getByTestId('violations'));
    expect(screen.getByText('Too short')).toBeInTheDocument();
    expect(screen.getByText('No uppercase letter')).toBeInTheDocument();
  });

  it('shows success card on 200 response', async () => {
    setHashToken('good-token');
    mockValidateToken.mockResolvedValue({ username: 'alice' });
    mockResetPassword.mockResolvedValue({ detail: 'Password has been reset.' });
    render(<ResetPassword onNavigate={mockNavigate} />);
    await waitFor(() => screen.getByTestId('reset-form'));

    const newPw = screen.getByTestId('new-password-field').querySelector('input')!;
    const confirmPw = screen.getByTestId('confirm-password-field').querySelector('input')!;
    fireEvent.change(newPw, { target: { value: 'ValidPass1!' } });
    fireEvent.change(confirmPw, { target: { value: 'ValidPass1!' } });
    fireEvent.click(screen.getByTestId('submit-button'));

    await waitFor(() => expect(screen.getByTestId('success-card')).toBeInTheDocument());
    expect(screen.getByText(/Password reset!/i)).toBeInTheDocument();
  });

  it('shows rate-limit message on 429', async () => {
    setHashToken('good-token');
    mockValidateToken.mockResolvedValue({ username: 'alice' });
    mockResetPassword.mockRejectedValue(new FakeApiError('rate limited', 429));
    render(<ResetPassword onNavigate={mockNavigate} />);
    await waitFor(() => screen.getByTestId('reset-form'));

    const newPw = screen.getByTestId('new-password-field').querySelector('input')!;
    const confirmPw = screen.getByTestId('confirm-password-field').querySelector('input')!;
    fireEvent.change(newPw, { target: { value: 'SomePass1!' } });
    fireEvent.change(confirmPw, { target: { value: 'SomePass1!' } });
    fireEvent.click(screen.getByTestId('submit-button'));

    await waitFor(() => screen.getByTestId('server-error'));
    expect(screen.getByText(/Too many requests/i)).toBeInTheDocument();
  });

  it('"Request a new link" on invalid card navigates to forgot-password', async () => {
    setHashToken(null);
    render(<ResetPassword onNavigate={mockNavigate} />);
    await waitFor(() => screen.getByTestId('invalid-card'));
    fireEvent.click(screen.getByTestId('request-new-link'));
    expect(mockNavigate).toHaveBeenCalledWith('auth/forgot-password');
  });

  it('"Sign in" button on success card navigates to login', async () => {
    setHashToken('good-token');
    mockValidateToken.mockResolvedValue({ username: 'alice' });
    mockResetPassword.mockResolvedValue({ detail: 'Password has been reset.' });
    render(<ResetPassword onNavigate={mockNavigate} />);
    await waitFor(() => screen.getByTestId('reset-form'));

    const newPw = screen.getByTestId('new-password-field').querySelector('input')!;
    const confirmPw = screen.getByTestId('confirm-password-field').querySelector('input')!;
    fireEvent.change(newPw, { target: { value: 'ValidPass1!' } });
    fireEvent.change(confirmPw, { target: { value: 'ValidPass1!' } });
    fireEvent.click(screen.getByTestId('submit-button'));

    await waitFor(() => screen.getByTestId('success-card'));
    fireEvent.click(screen.getByTestId('sign-in-button'));
    expect(mockNavigate).toHaveBeenCalledWith('login');
  });

  it('"Back to sign in" footer navigates to login', async () => {
    setHashToken(null);
    render(<ResetPassword onNavigate={mockNavigate} />);
    await waitFor(() => screen.getByTestId('invalid-card'));
    fireEvent.click(screen.getByTestId('back-to-login'));
    expect(mockNavigate).toHaveBeenCalledWith('login');
  });
});
