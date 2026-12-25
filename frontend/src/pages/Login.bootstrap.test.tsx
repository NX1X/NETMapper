// Tests for the first-run bootstrap flow on the Login page.
//
// The Login page probes GET /auth/bootstrap-status on mount. When the
// response is { needs_bootstrap: true } it renders the "Set up your admin
// account" form instead of the sign-in form. Submitting the form calls
// POST /auth/bootstrap, which on success invokes onAuthenticated so the
// App re-fetches /auth/me and drops the user on the dashboard.

import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Login } from './Login';

vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => ({ profile: null, loading: false, error: null, refresh: vi.fn() }),
  _resetOrganizationCache: vi.fn(),
  refreshOrganizationProfile: vi.fn(),
}));

vi.mock('../services/api', async () => {
  const actual = await vi.importActual<typeof import('../services/api')>('../services/api');
  return {
    ApiError: actual.ApiError,
    authApi: {
      login: vi.fn(),
      me: vi.fn(),
      logout: vi.fn(),
      getBootstrapStatus: vi.fn(),
      bootstrapFirstAdmin: vi.fn(),
    },
    totpLoginApi: { complete: vi.fn() },
  };
});

import { ApiError, authApi } from '../services/api';

const mockedStatus = vi.mocked(authApi.getBootstrapStatus);
const mockedBootstrap = vi.mocked(authApi.bootstrapFirstAdmin);
const mockedLogin = vi.mocked(authApi.login);

afterEach(() => {
  vi.clearAllMocks();
});

describe('<Login /> bootstrap', () => {
  it('shows the sign-in form when the deployment is not empty', async () => {
    mockedStatus.mockResolvedValueOnce({ needs_bootstrap: false });
    render(<Login onAuthenticated={() => {}} />);
    // Sign-in form appears once the async bootstrap-status probe resolves.
    expect(
      await screen.findByRole('button', { name: /sign in/i })
    ).toBeInTheDocument();
    expect(screen.queryByTestId('bootstrap-panel')).not.toBeInTheDocument();
  });

  it('shows the bootstrap panel when needs_bootstrap is true', async () => {
    mockedStatus.mockResolvedValueOnce({ needs_bootstrap: true });
    render(<Login onAuthenticated={() => {}} />);
    expect(await screen.findByTestId('bootstrap-panel')).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: /set up your admin account/i })
    ).toBeInTheDocument();
    // The classic "Sign in" button should NOT be present in bootstrap mode.
    expect(
      screen.queryByRole('button', { name: /^sign in$/i })
    ).not.toBeInTheDocument();
  });

  it('creates the admin and calls onAuthenticated on success', async () => {
    mockedStatus.mockResolvedValueOnce({ needs_bootstrap: true });
    mockedBootstrap.mockResolvedValueOnce({
      access_token: 'tok',
      token_type: 'bearer',
    });
    const onAuthenticated = vi.fn();
    const user = userEvent.setup();

    render(<Login onAuthenticated={onAuthenticated} />);
    const codeInput = await screen.findByTestId('bootstrap-setup-code');
    const usernameInput = screen.getByTestId('bootstrap-username');
    const passwordInput = screen.getByTestId('bootstrap-password');
    const confirmInput = screen.getByTestId('bootstrap-confirm-password');

    await user.type(codeInput, '  AbC-123_xyz  ');
    await user.type(usernameInput, 'root');
    await user.type(passwordInput, 'Sxb98Q-MzT7v-pP0');
    await user.type(confirmInput, 'Sxb98Q-MzT7v-pP0');
    await user.click(screen.getByTestId('bootstrap-submit'));

    await waitFor(() => {
      expect(mockedBootstrap).toHaveBeenCalledWith({
        username: 'root',
        password: 'Sxb98Q-MzT7v-pP0',
        setup_code: 'AbC-123_xyz',
      });
    });
    expect(onAuthenticated).toHaveBeenCalledTimes(1);
    // Sign-in path must not have been touched.
    expect(mockedLogin).not.toHaveBeenCalled();
  });

  it('surfaces a client-side error when the two passwords do not match', async () => {
    mockedStatus.mockResolvedValueOnce({ needs_bootstrap: true });
    const user = userEvent.setup();

    render(<Login onAuthenticated={() => {}} />);
    await user.type(await screen.findByTestId('bootstrap-setup-code'), 'code-123');
    await user.type(screen.getByTestId('bootstrap-username'), 'root');
    await user.type(screen.getByTestId('bootstrap-password'), 'aaaaaaaa');
    await user.type(screen.getByTestId('bootstrap-confirm-password'), 'bbbbbbbb');
    await user.click(screen.getByTestId('bootstrap-submit'));

    expect(
      await screen.findByTestId('bootstrap-error')
    ).toHaveTextContent(/passwords do not match/i);
    // No network call should have been fired.
    expect(mockedBootstrap).not.toHaveBeenCalled();
  });

  it('falls back to the sign-in form when the backend returns 409', async () => {
    mockedStatus.mockResolvedValueOnce({ needs_bootstrap: true });
    mockedBootstrap.mockRejectedValueOnce(
      new ApiError('conflict', 409, { detail: 'Bootstrap already completed.' })
    );
    const user = userEvent.setup();

    render(<Login onAuthenticated={() => {}} />);
    await user.type(await screen.findByTestId('bootstrap-setup-code'), 'code-123');
    await user.type(screen.getByTestId('bootstrap-username'), 'root');
    await user.type(screen.getByTestId('bootstrap-password'), 'Sxb98Q-MzT7v-pP0');
    await user.type(screen.getByTestId('bootstrap-confirm-password'), 'Sxb98Q-MzT7v-pP0');
    await user.click(screen.getByTestId('bootstrap-submit'));

    // Panel should switch back to the classic login form.
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument()
    );
    expect(screen.queryByTestId('bootstrap-panel')).not.toBeInTheDocument();
  });

  it('shows the policy message on 422 with structured detail', async () => {
    mockedStatus.mockResolvedValueOnce({ needs_bootstrap: true });
    mockedBootstrap.mockRejectedValueOnce(
      new ApiError('bad password', 422, {
        detail: {
          message: 'Password too short',
          violations: ['min_length'],
        },
      })
    );
    const user = userEvent.setup();

    render(<Login onAuthenticated={() => {}} />);
    await user.type(await screen.findByTestId('bootstrap-setup-code'), 'code-123');
    await user.type(screen.getByTestId('bootstrap-username'), 'root');
    await user.type(screen.getByTestId('bootstrap-password'), 'abcdefgh');
    await user.type(screen.getByTestId('bootstrap-confirm-password'), 'abcdefgh');
    await user.click(screen.getByTestId('bootstrap-submit'));

    const err = await screen.findByTestId('bootstrap-error');
    expect(err).toHaveTextContent(/password too short/i);
  });

  it('explains where to find the setup code', async () => {
    mockedStatus.mockResolvedValueOnce({ needs_bootstrap: true });
    render(<Login onAuthenticated={() => {}} />);
    const help = await screen.findByTestId('bootstrap-setup-code-help');
    expect(help).toHaveTextContent(
      'docker compose logs backend | grep "SETUP CODE"'
    );
  });

  it('names the installer, links the install guide and shows the password rules', async () => {
    mockedStatus.mockResolvedValueOnce({ needs_bootstrap: true });
    render(<Login onAuthenticated={() => {}} />);
    const help = await screen.findByTestId('bootstrap-setup-code-help');
    expect(help).toHaveTextContent(/docker installer \(install\.sh\) prints it/i);
    expect(help).toHaveTextContent('NETMAPPER SETUP CODE:');
    const guide = within(help).getByRole('link', { name: /install guide/i });
    expect(guide).toHaveAttribute(
      'href',
      'https://github.com/NX1X/NETMapper/blob/main/docs/install/docker-compose.md#5-create-the-first-admin-user'
    );
    // The rules hint is the password field's description.
    expect(screen.getByTestId('bootstrap-password')).toHaveAccessibleDescription(
      /at least 12 characters/i
    );
  });

  it('keeps the submit button disabled until a setup code is entered', async () => {
    mockedStatus.mockResolvedValueOnce({ needs_bootstrap: true });
    const user = userEvent.setup();

    render(<Login onAuthenticated={() => {}} />);
    await user.type(await screen.findByTestId('bootstrap-username'), 'root');
    await user.type(screen.getByTestId('bootstrap-password'), 'Sxb98Q-MzT7v-pP0');
    await user.type(screen.getByTestId('bootstrap-confirm-password'), 'Sxb98Q-MzT7v-pP0');
    expect(screen.getByTestId('bootstrap-submit')).toBeDisabled();

    await user.type(screen.getByTestId('bootstrap-setup-code'), 'code-123');
    expect(screen.getByTestId('bootstrap-submit')).toBeEnabled();
  });

  it('shows a setup-code message on 403', async () => {
    mockedStatus.mockResolvedValueOnce({ needs_bootstrap: true });
    mockedBootstrap.mockRejectedValueOnce(
      new ApiError('forbidden', 403, { detail: 'A valid setup code is required.' })
    );
    const user = userEvent.setup();

    render(<Login onAuthenticated={() => {}} />);
    await user.type(await screen.findByTestId('bootstrap-setup-code'), 'wrong');
    await user.type(screen.getByTestId('bootstrap-username'), 'root');
    await user.type(screen.getByTestId('bootstrap-password'), 'Sxb98Q-MzT7v-pP0');
    await user.type(screen.getByTestId('bootstrap-confirm-password'), 'Sxb98Q-MzT7v-pP0');
    await user.click(screen.getByTestId('bootstrap-submit'));

    const err = await screen.findByTestId('bootstrap-error');
    expect(err).toHaveTextContent(/setup code is missing or wrong/i);
    // Still in bootstrap mode so the user can retry.
    expect(screen.getByTestId('bootstrap-panel')).toBeInTheDocument();
  });

  it('defaults to the sign-in form when the status probe throws', async () => {
    // If the /auth/bootstrap-status probe fails (backend down / 500),
    // gracefully fall back to the sign-in form so the user can still try.
    mockedStatus.mockRejectedValueOnce(new Error('net down'));
    render(<Login onAuthenticated={() => {}} />);
    expect(
      await screen.findByRole('button', { name: /sign in/i })
    ).toBeInTheDocument();
    expect(screen.queryByTestId('bootstrap-panel')).not.toBeInTheDocument();
  });
});
