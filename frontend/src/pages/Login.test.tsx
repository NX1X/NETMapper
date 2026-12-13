// Smoke tests for the Login page.
//
// authApi.login is mocked so we never touch axios; the test then asserts
// the three things the parent App.tsx depends on: the form renders, a
// successful submit calls onAuthenticated, and a 401 surfaces an error
// without calling onAuthenticated.

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Login } from './Login';

// Mock useOrganization so Login.tsx doesn't fire a real fetch.
vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => ({ profile: null, loading: false, error: null, refresh: vi.fn() }),
  _resetOrganizationCache: vi.fn(),
  refreshOrganizationProfile: vi.fn(),
}));

// Vitest hoists vi.mock(), so the factory cannot reference outer
// variables. We grab the mocked function inside each test via the
// `vi.mocked()` helper. We re-export the real ApiError class so the
// `err instanceof ApiError` branch in Login.tsx still matches.
vi.mock('../services/api', async () => {
  const actual =
    await vi.importActual<typeof import('../services/api')>('../services/api');
  return {
    ApiError: actual.ApiError,
    authApi: {
      login: vi.fn(),
      me: vi.fn(),
      logout: vi.fn(),
      getToken: vi.fn(),
      // Bootstrap-status check on Login mount. Default the
      // mock to "not needed" so the classic login form renders and the
      // pre-existing assertions still find the sign-in button.
      getBootstrapStatus: vi.fn().mockResolvedValue({ needs_bootstrap: false }),
      bootstrapFirstAdmin: vi.fn(),
    },
    // totpLoginApi is used in the TOTP second-step path.
    totpLoginApi: {
      complete: vi.fn(),
    },
  };
});

import { ApiError, authApi } from '../services/api';

const mockedLogin = vi.mocked(authApi.login);

afterEach(() => {
  vi.clearAllMocks();
});

describe('<Login />', () => {
  it('renders the username/password form', async () => {
    render(<Login onAuthenticated={() => {}} />);

    expect(screen.getByRole('heading', { name: /netmapper/i })).toBeInTheDocument();
    // The login form renders after the async bootstrap-status
    // check resolves (mocked to needs_bootstrap: false), so wait for the
    // Sign In button to appear before the input assertions.
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument()
    );
    expect(screen.getByRole('textbox', { name: /username/i })).toBeInTheDocument();
    expect(document.querySelector('input[autocomplete="current-password"]')).toBeTruthy();
  });

  it('calls authApi.login and onAuthenticated with valid credentials', async () => {
    const user = userEvent.setup();
    mockedLogin.mockResolvedValueOnce({
      access_token: 'tok-abc',
      token_type: 'bearer',
    });
    const onAuthenticated = vi.fn();

    render(<Login onAuthenticated={onAuthenticated} />);

    // Wait for the bootstrap check to resolve before typing.
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument()
    );
    await user.type(screen.getByRole('textbox', { name: /username/i }), 'admin');
    // Use autocomplete to find the password input specifically.
    const pwInput = document.querySelector<HTMLInputElement>('input[autocomplete="current-password"]')!;
    await user.type(pwInput, 'hunter2');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() => {
      expect(mockedLogin).toHaveBeenCalledWith({
        username: 'admin',
        password: 'hunter2',
      });
    });
    expect(onAuthenticated).toHaveBeenCalledTimes(1);
  });

  it('shows an error message on 401 and does not call onAuthenticated', async () => {
    const user = userEvent.setup();
    // Mirrors what the fetch wrapper throws on a 401 response.
    const apiError401 = new ApiError('Invalid credentials', 401, {
      detail: 'Invalid credentials',
    });
    mockedLogin.mockRejectedValueOnce(apiError401);
    const onAuthenticated = vi.fn();

    render(<Login onAuthenticated={onAuthenticated} />);

    await waitFor(() =>
      expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument()
    );
    await user.type(screen.getByRole('textbox', { name: /username/i }), 'admin');
    const pwInput = document.querySelector<HTMLInputElement>('input[autocomplete="current-password"]')!;
    await user.type(pwInput, 'wrong');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() => {
      expect(
        screen.getByText(/incorrect username or password/i)
      ).toBeInTheDocument();
    });
    expect(onAuthenticated).not.toHaveBeenCalled();
  });
});
