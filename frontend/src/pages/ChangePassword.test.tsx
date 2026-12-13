// Vitest unit tests for the ChangePassword page.
//
// Coverage targets:
//   - Page renders form with current/new/confirm fields.
//   - Mismatched passwords show an inline error.
//   - Mismatch prevents form submission.
//   - Successful submission calls authApi.changePassword and fires onPasswordChanged.
//   - 401 from the API shows "Old password is incorrect."
//   - 400/422 with violation array shows each violation.
//   - Sign out button calls onLogout.
//
// Manual smoke equivalent: log in as any user, navigate to the
// Change Password page (via AppBar user menu or direct URL if
// must_change_password is true), enter mismatched passwords and verify
// the error, then enter a valid old + new password and confirm success.

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ChangePassword } from './ChangePassword';

const { mockChangePassword } = vi.hoisted(() => ({
  mockChangePassword: vi.fn(),
}));

vi.mock('../services/api', async () => {
  const actual = await vi.importActual<typeof import('../services/api')>('../services/api');
  return {
    ...actual,
    authApi: {
      ...({} as typeof actual.authApi),
      changePassword: mockChangePassword,
    },
  };
});

afterEach(() => {
  vi.clearAllMocks();
});

const DEFAULT_PROPS = {
  username: 'testuser',
  onPasswordChanged: vi.fn(),
  onLogout: vi.fn(),
};

// MUI TextField renders labels as floating labels; use autocomplete attributes
// to locate specific inputs more robustly.
function getCurrentPasswordInput() {
  return document.querySelector<HTMLInputElement>(
    'input[autocomplete="current-password"]'
  )!;
}

function getNewPasswordInputs() {
  // Both "New password" and "Confirm new password" share autocomplete="new-password".
  return document.querySelectorAll<HTMLInputElement>(
    'input[autocomplete="new-password"]'
  );
}

describe('<ChangePassword />', () => {
  it('renders the page heading', () => {
    render(<ChangePassword {...DEFAULT_PROPS} />);
    expect(screen.getByRole('heading', { name: /change your password/i })).toBeInTheDocument();
  });

  it('renders three password inputs (current, new, confirm)', () => {
    render(<ChangePassword {...DEFAULT_PROPS} />);
    expect(getCurrentPasswordInput()).toBeTruthy();
    // Two inputs share autocomplete="new-password" (new + confirm)
    expect(getNewPasswordInputs()).toHaveLength(2);
  });

  it('renders the Change Password submit button', () => {
    render(<ChangePassword {...DEFAULT_PROPS} />);
    expect(screen.getByRole('button', { name: /change password/i })).toBeInTheDocument();
  });

  it('displays the username in the info alert', () => {
    render(<ChangePassword {...DEFAULT_PROPS} />);
    expect(screen.getByText(/testuser/i)).toBeInTheDocument();
  });

  it('submit button is disabled when fields are empty', () => {
    render(<ChangePassword {...DEFAULT_PROPS} />);
    expect(screen.getByRole('button', { name: /change password/i })).toBeDisabled();
  });

  it('shows mismatch error when confirm password differs from new password', async () => {
    const user = userEvent.setup();
    render(<ChangePassword {...DEFAULT_PROPS} />);

    const [newInput, confirmInput] = Array.from(getNewPasswordInputs());
    await user.type(newInput, 'GoodPass12345!');
    await user.type(confirmInput, 'DifferentPass999!');

    expect(screen.getByText(/passwords do not match/i)).toBeInTheDocument();
  });

  it('submit button is disabled while passwords do not match', async () => {
    const user = userEvent.setup();
    render(<ChangePassword {...DEFAULT_PROPS} />);

    const [newInput, confirmInput] = Array.from(getNewPasswordInputs());
    await user.type(getCurrentPasswordInput(), 'OldPass!');
    await user.type(newInput, 'GoodPass12345!');
    await user.type(confirmInput, 'NoMatch!');

    expect(screen.getByRole('button', { name: /change password/i })).toBeDisabled();
  });

  it('calls authApi.changePassword and onPasswordChanged on success', async () => {
    mockChangePassword.mockResolvedValueOnce(undefined);
    const onPasswordChanged = vi.fn();
    const user = userEvent.setup();

    render(
      <ChangePassword
        username="testuser"
        onPasswordChanged={onPasswordChanged}
        onLogout={vi.fn()}
      />
    );

    const [newInput, confirmInput] = Array.from(getNewPasswordInputs());
    await user.type(getCurrentPasswordInput(), 'OldPass12345!');
    await user.type(newInput, 'NewStr0ngP@ss!');
    await user.type(confirmInput, 'NewStr0ngP@ss!');
    await user.click(screen.getByRole('button', { name: /change password/i }));

    await waitFor(() => {
      expect(mockChangePassword).toHaveBeenCalledWith({
        old_password: 'OldPass12345!',
        new_password: 'NewStr0ngP@ss!',
      });
    });
    expect(onPasswordChanged).toHaveBeenCalledTimes(1);
  });

  it('shows "Old password is incorrect" on 401', async () => {
    const { ApiError } = await import('../services/api');
    mockChangePassword.mockRejectedValueOnce(new ApiError('Unauthorized', 401, {}));
    const user = userEvent.setup();
    render(<ChangePassword {...DEFAULT_PROPS} />);

    const [newInput, confirmInput] = Array.from(getNewPasswordInputs());
    await user.type(getCurrentPasswordInput(), 'WrongOld!');
    await user.type(newInput, 'NewStr0ngP@ss!');
    await user.type(confirmInput, 'NewStr0ngP@ss!');
    await user.click(screen.getByRole('button', { name: /change password/i }));

    await waitFor(() => {
      expect(screen.getByText(/old password is incorrect/i)).toBeInTheDocument();
    });
  });

  it('shows policy violations list on 400 with violations array', async () => {
    const { ApiError } = await import('../services/api');
    mockChangePassword.mockRejectedValueOnce(
      new ApiError('Bad Request', 400, {
        violations: ['Too short', 'Found in breach corpus'],
        policy: 'hibp',
      })
    );
    const user = userEvent.setup();
    render(<ChangePassword {...DEFAULT_PROPS} />);

    const [newInput, confirmInput] = Array.from(getNewPasswordInputs());
    await user.type(getCurrentPasswordInput(), 'OldPass!');
    await user.type(newInput, 'weakpass1234');
    await user.type(confirmInput, 'weakpass1234');
    await user.click(screen.getByRole('button', { name: /change password/i }));

    await waitFor(() => {
      expect(screen.getByText(/too short/i)).toBeInTheDocument();
      expect(screen.getByText(/breach corpus/i)).toBeInTheDocument();
    });
  });

  it('Sign out button calls onLogout', async () => {
    const onLogout = vi.fn();
    const user = userEvent.setup();
    render(<ChangePassword username="u" onPasswordChanged={vi.fn()} onLogout={onLogout} />);

    await user.click(screen.getByRole('button', { name: /sign out/i }));
    expect(onLogout).toHaveBeenCalledTimes(1);
  });
});
