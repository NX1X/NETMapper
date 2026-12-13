// TwoFactorSetup page tests
//
// Coverage targets:
//   1. Disabled state renders correctly
//   2. Clicking "Enable 2FA" asks for the password, then calls
//      twoFactorApi.setup(password) and shows setup view
//   3. Setup view shows the provisioning_uri text and backup codes
//   4. Verify flow happy path: correct code -> enabled state
//   5. Disable and regenerate need the password and a TOTP or backup code
//   6. 429 / error on verify surfaces to the user

import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { TwoFactorSetup } from './TwoFactorSetup';
// Resolves to the mocked ApiError class below (vi.mock is hoisted).
import { ApiError as MockApiError } from '../services/api';

// Hoisted mocks for twoFactorApi methods.
const {
  mockStatus,
  mockSetup,
  mockVerify,
  mockDisable,
  mockRegen,
} = vi.hoisted(() => ({
  mockStatus: vi.fn(),
  mockSetup: vi.fn(),
  mockVerify: vi.fn(),
  mockDisable: vi.fn(),
  mockRegen: vi.fn(),
}));

vi.mock('../services/api', () => ({
  twoFactorApi: {
    status: mockStatus,
    setup: mockSetup,
    verify: mockVerify,
    disable: mockDisable,
    regenerateBackupCodes: mockRegen,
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

/** Fill the "Enable two-factor authentication" password dialog and submit. */
async function confirmPassword(
  user: ReturnType<typeof userEvent.setup>,
  password: string
) {
  const dialog = await screen.findByRole('dialog');
  await user.type(within(dialog).getByLabelText(/your password/i), password);
  await user.click(within(dialog).getByRole('button', { name: /continue/i }));
}

const disabledStatus = { enabled: false, verified_at: null, backup_codes_remaining: 0 };
const enabledStatus = {
  enabled: true,
  verified_at: '2026-05-28T10:00:00Z',
  backup_codes_remaining: 8,
};
const setupResponse = {
  secret: 'JBSWY3DPEHPK3PXP',
  provisioning_uri: 'otpauth://totp/NETMapper:admin?secret=JBSWY3DPEHPK3PXP&issuer=NETMapper',
  backup_codes: Array.from({ length: 10 }, (_, i) => `backup-code-${i + 1}`),
};

afterEach(() => {
  vi.clearAllMocks();
});

// ----------------------------------------------------------------
// 1. Disabled state renders correctly
// ----------------------------------------------------------------
describe('<TwoFactorSetup /> - disabled state', () => {
  beforeEach(() => {
    mockStatus.mockResolvedValue(disabledStatus);
  });

  it('renders the page heading', async () => {
    render(<TwoFactorSetup />);
    expect(await screen.findByRole('heading', { name: /two-factor authentication/i, level: 1 })).toBeInTheDocument();
  });

  it('shows "2FA is not enabled" and "Enable 2FA" button', async () => {
    render(<TwoFactorSetup />);
    expect(await screen.findByText(/2FA is not enabled/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /enable 2fa/i })).toBeInTheDocument();
  });
});

// ----------------------------------------------------------------
// 2. Clicking "Enable 2FA" calls setup() and shows setup view
// ----------------------------------------------------------------
describe('<TwoFactorSetup /> - enabling 2FA (setup view)', () => {
  beforeEach(() => {
    mockStatus.mockResolvedValue(disabledStatus);
    mockSetup.mockResolvedValue(setupResponse);
  });

  it('clicking "Enable 2FA" asks for the password, then calls setup', async () => {
    const user = userEvent.setup();
    render(<TwoFactorSetup />);

    const btn = await screen.findByRole('button', { name: /enable 2fa/i });
    await user.click(btn);
    // No secret is requested before the password is confirmed.
    expect(mockSetup).not.toHaveBeenCalled();

    await confirmPassword(user, 'my-password');

    await waitFor(() => {
      expect(mockSetup).toHaveBeenCalledWith('my-password');
    });
  });

  it('shows an error and stays in the dialog on a wrong password (400)', async () => {
    mockSetup.mockReset();
    mockSetup.mockRejectedValueOnce(
      new MockApiError('Incorrect password.', 400, { detail: 'Incorrect password.' })
    );
    const user = userEvent.setup();
    render(<TwoFactorSetup />);

    await user.click(await screen.findByRole('button', { name: /enable 2fa/i }));
    await confirmPassword(user, 'wrong');

    expect(
      await screen.findByText(/incorrect password/i)
    ).toBeInTheDocument();
    expect(screen.queryByText(/shown ONCE/i)).not.toBeInTheDocument();
  });

  // ----------------------------------------------------------------
  // 3. Setup view shows the provisioning_uri text and backup codes
  // ----------------------------------------------------------------
  it('setup view renders the provisioning URI and backup codes', async () => {
    const user = userEvent.setup();
    render(<TwoFactorSetup />);

    const btn = await screen.findByRole('button', { name: /enable 2fa/i });
    await user.click(btn);
    await confirmPassword(user, 'my-password');

    await waitFor(() => {
      expect(screen.getByText(/otpauth:\/\/totp/i)).toBeInTheDocument();
    });
    // At least one backup code visible
    expect(screen.getByText('backup-code-1')).toBeInTheDocument();
    // Warning shown
    expect(screen.getByText(/shown ONCE/i)).toBeInTheDocument();
  });
});

// ----------------------------------------------------------------
// 4. Verify flow happy path
// ----------------------------------------------------------------
describe('<TwoFactorSetup /> - verify flow happy path', () => {
  it('entering correct code and submitting activates 2FA', async () => {
    mockStatus
      .mockResolvedValueOnce(disabledStatus)  // initial load
      .mockResolvedValueOnce(enabledStatus);  // re-fetch after verify
    mockSetup.mockResolvedValue(setupResponse);
    mockVerify.mockResolvedValue({ enabled: true });

    const user = userEvent.setup();
    render(<TwoFactorSetup />);

    // Open setup view
    await user.click(await screen.findByRole('button', { name: /enable 2fa/i }));
    await confirmPassword(user, 'my-password');
    // Wait for setup view
    await screen.findByText(/shown ONCE/i);

    // Type a 6-digit code
    const input = screen.getByPlaceholderText('000000');
    await user.type(input, '123456');

    await user.click(screen.getByRole('button', { name: /activate 2fa/i }));

    await waitFor(() => {
      expect(mockVerify).toHaveBeenCalledWith('123456');
    });
    // After verify, the enabled state should appear
    await waitFor(() => {
      expect(screen.getByText(/2FA is active/i)).toBeInTheDocument();
    });
  });
});

// ----------------------------------------------------------------
// 5. Disable requires password - dialog opens and calls disable
// ----------------------------------------------------------------
describe('<TwoFactorSetup /> - disable 2FA', () => {
  it('clicking "Disable 2FA" opens password dialog and calls disable', async () => {
    mockStatus
      .mockResolvedValueOnce(enabledStatus)
      .mockResolvedValueOnce(disabledStatus);
    mockDisable.mockResolvedValue({ disabled: true });

    const user = userEvent.setup();
    render(<TwoFactorSetup />);

    // Wait for enabled state
    await screen.findByText(/2FA is active/i);

    // The "Disable 2FA" button is wrapped in a MUI Tooltip whose title
    // ("Deactivate 2FA...") becomes the accessible name. Use getByText to
    // locate it, then click. Alternatively, find by the Tooltip aria-label.
    const disableBtn = screen.getAllByRole('button').find(
      (b) => b.textContent?.includes('Disable 2FA')
    );
    expect(disableBtn).toBeDefined();
    await user.click(disableBtn!);

    // Dialog should open
    await waitFor(() => {
      expect(screen.getByRole('dialog')).toBeInTheDocument();
    });

    // Scope queries to the open dialog to avoid matching the hidden regen dialog.
    const dialog = screen.getByRole('dialog');
    await user.type(within(dialog).getByLabelText(/your password/i), 'mypassword');
    // The dialog confirm button has text "Disable 2FA"
    const confirmBtn = within(dialog).getAllByRole('button').find(
      (b) => b.textContent?.includes('Disable 2FA')
    );
    expect(confirmBtn).toBeDefined();
    // The password alone is not enough: the second factor is required too.
    expect(confirmBtn).toBeDisabled();
    await user.type(
      within(dialog).getByLabelText(/authenticator code or backup code/i),
      '123456'
    );
    expect(confirmBtn).toBeEnabled();
    await user.click(confirmBtn!);

    await waitFor(() => {
      expect(mockDisable).toHaveBeenCalledWith('mypassword', '123456');
    });
  });

  it('shows the code error when disable returns 400', async () => {
    mockStatus.mockReset();
    mockStatus.mockResolvedValue(enabledStatus);
    mockDisable.mockReset();
    mockDisable.mockRejectedValueOnce(new MockApiError('Bad code', 400, {}));

    const user = userEvent.setup();
    render(<TwoFactorSetup />);
    await screen.findByText(/2FA is active/i);
    const disableBtn = screen.getAllByRole('button').find(
      (b) => b.textContent?.includes('Disable 2FA')
    );
    await user.click(disableBtn!);
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByLabelText(/your password/i), 'mypassword');
    await user.type(
      within(dialog).getByLabelText(/authenticator code or backup code/i),
      'WRONGCODE1'
    );
    const confirmBtn = within(dialog).getAllByRole('button').find(
      (b) => b.textContent?.includes('Disable 2FA')
    );
    await user.click(confirmBtn!);

    expect(
      await within(dialog).findByText(/authenticator code or backup code is missing or incorrect/i)
    ).toBeInTheDocument();
    expect(screen.getByRole('dialog')).toBeInTheDocument();
  });
});

describe('<TwoFactorSetup /> - regenerate backup codes', () => {
  it('needs the password and a code, and passes both', async () => {
    mockStatus.mockReset();
    mockStatus.mockResolvedValue(enabledStatus);
    mockRegen.mockReset();
    mockRegen.mockResolvedValue({ backup_codes: ['AAAAAAAAAA'] });

    const user = userEvent.setup();
    render(<TwoFactorSetup />);
    await screen.findByText(/2FA is active/i);
    const regenBtn = screen.getAllByRole('button').find(
      (b) => b.textContent?.includes('Regenerate backup codes')
    );
    await user.click(regenBtn!);
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByLabelText(/your password/i), 'pw');
    const confirmBtn = within(dialog).getAllByRole('button').find(
      (b) => b.textContent?.includes('Regenerate')
    );
    expect(confirmBtn).toBeDisabled();
    await user.type(
      within(dialog).getByLabelText(/authenticator code or backup code/i),
      ' 654321 '
    );
    await user.click(confirmBtn!);

    await waitFor(() => {
      expect(mockRegen).toHaveBeenCalledWith('pw', '654321');
    });
  });
});

// ----------------------------------------------------------------
// 6. Error on wrong code surfaces to the user
// ----------------------------------------------------------------
describe('<TwoFactorSetup /> - verify error', () => {
  it('shows error when verify returns 400 (wrong code)', async () => {
    const { ApiError } = await import('../services/api');
    mockStatus.mockResolvedValue(disabledStatus);
    mockSetup.mockResolvedValue(setupResponse);
    mockVerify.mockRejectedValue(new ApiError('Bad code', 400, {}));

    const user = userEvent.setup();
    render(<TwoFactorSetup />);

    await user.click(await screen.findByRole('button', { name: /enable 2fa/i }));
    await confirmPassword(user, 'my-password');
    await screen.findByText(/shown ONCE/i);

    const input = screen.getByPlaceholderText('000000');
    await user.type(input, '000000');
    await user.click(screen.getByRole('button', { name: /activate 2fa/i }));

    await waitFor(() => {
      expect(screen.getByText(/incorrect code/i)).toBeInTheDocument();
    });
  });
});
