// FirstRunWizard tests.
//
// Coverage targets (spec says >= 6 tests):
//   1. Renders step 1 (Welcome) content when open=true.
//   2. "Skip" on step 2 advances to step 3 without calling switchApi.create.
//   3. Full happy-path: create switch -> email -> AI -> alert rules -> Finish
//      marks dismissed + calls welcomeApi.markSeen.
//   4. Esc / onClose (Finish path) sets localStorage key.
//   5. Second mount with dismissed=true still renders (App.tsx decides; the
//      wizard does not check localStorage itself on mount).
//   6. Step 2 submit calls switchApi.create and advances to step 3 on success.
//   7. Step 2 submit shows error when switchApi.create rejects.
//   8. Step 5 "Add starter alert rules" calls sampleAlertRulesApi.createStarters.

import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { FirstRunWizard } from './FirstRunWizard';
import { ADMIN, OPERATOR, asUser } from '../test/permissions';

// ---- Mock API modules -------------------------------------------------------

vi.mock('../services/api', () => ({
  switchApi: {
    create: vi.fn(),
  },
  notificationChannelApi: {
    create: vi.fn(),
  },
  aiConfigApi: {
    create: vi.fn(),
  },
  welcomeApi: {
    markSeen: vi.fn(),
  },
  bootstrapApi: {
    getStatus: vi.fn(),
  },
  sampleAlertRulesApi: {
    createStarters: vi.fn(),
  },
}));

import {
  switchApi,
  notificationChannelApi,
  aiConfigApi,
  welcomeApi,
  sampleAlertRulesApi,
} from '../services/api';

// Helper: render the wizard open
const renderOpen = () =>
  render(<FirstRunWizard open={true} onClose={vi.fn()} />);

// Helper: advance from the welcome step (step 0) - the "Next" button was
// renamed to "Continue" in bug fix b7ab4c5 (Next and Skip were literally
// the same handler; step 0 now uses Continue as the "start" affordance).
const clickContinue = async (user: ReturnType<typeof userEvent.setup>) => {
  const cont = screen.getByRole('button', { name: /continue/i });
  await user.click(cont);
};

// Helper: advance by clicking "Skip" on form steps 1-3. Post b7ab4c5 the
// visible label is "Skip this step" (still matches /skip/i).
const clickSkip = async (user: ReturnType<typeof userEvent.setup>) => {
  const skip = screen.getByRole('button', { name: /skip/i });
  await user.click(skip);
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(switchApi.create).mockResolvedValue({
    id: 1,
    name: 'sw1',
    ip_address: '10.0.0.1',
    username: 'admin',
    device_type: null,
    port: 22,
    is_active: true,
    last_scan: null,
    auth_method: 'password',
    has_ssh_key: false,
  });
  vi.mocked(notificationChannelApi.create).mockResolvedValue({
    id: 1,
    name: 'Email notifications',
    type: 'email',
    is_active: true,
    config: {},
    quiet_hours_start: null,
    quiet_hours_end: null,
    created_at: '',
    updated_at: '',
  });
  vi.mocked(aiConfigApi.create).mockResolvedValue({
    id: 1,
    user_id: 1,
    provider: 'openai',
    has_key: true,
    model: null,
    base_url: null,
    scope: 'user',
    is_active: true,
    created_at: '',
    updated_at: '',
    last_used_at: null,
    total_queries: 0,
    total_tokens_in: 0,
    total_tokens_out: 0,
    last_status: null,
    last_error: null,
  });
  vi.mocked(welcomeApi.markSeen).mockResolvedValue(undefined);
  vi.mocked(sampleAlertRulesApi.createStarters).mockResolvedValue({
    created: 3,
    skipped: 0,
  });
});

// ---- Test 1: renders step 1 content when open --------------------------------

describe('FirstRunWizard', () => {
  it('renders welcome content on step 1 when open', () => {
    renderOpen();
    expect(screen.getByText(/NETMapper Setup/i)).toBeInTheDocument();
    expect(screen.getByText(/Welcome to NETMapper/i)).toBeInTheDocument();
    // Step 0 shows "Continue" (not "Next") - see clickContinue helper note.
    expect(screen.getByRole('button', { name: /continue/i })).toBeInTheDocument();
  });

  // ---- Test 2: Skip on step 2 advances without calling switchApi.create -----

  it('Skip on step 2 advances to step 3 without calling switchApi.create', async () => {
    const user = userEvent.setup();
    renderOpen();

    // Advance to step 2
    await clickContinue(user);
    expect(screen.getByText(/Add your first switch/i)).toBeInTheDocument();

    // Skip step 2
    await clickSkip(user);

    // Now on step 3 (SMTP)
    expect(screen.getByText(/Configure email notifications/i)).toBeInTheDocument();
    expect(switchApi.create).not.toHaveBeenCalled();
  });

  // ---- Test 3: Full happy-path ------------------------------------------------

  it('full happy-path: switch + email + AI + alert rules -> Finish marks dismissed', async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    render(<FirstRunWizard open={true} onClose={onClose} />);

    // Step 1 - Next
    await clickContinue(user);

    // Step 2 - fill form and add switch. Fields are filled with one change
    // event each: typing about 60 characters key by key across the steps
    // made this test slow enough to risk the 5 s timeout under CPU load.
    fireEvent.change(screen.getByLabelText(/Switch name/i), { target: { value: 'core-sw' } });
    fireEvent.change(screen.getByLabelText(/Management IP/i), { target: { value: '10.0.0.1' } });
    fireEvent.change(screen.getByLabelText(/SSH username/i), { target: { value: 'admin' } });
    fireEvent.change(screen.getByLabelText(/SSH password/i), { target: { value: 'pass' } });
    await user.click(screen.getByRole('button', { name: /Add switch/i }));
    await waitFor(() =>
      expect(switchApi.create).toHaveBeenCalledWith(
        expect.objectContaining({ name: 'core-sw' })
      )
    );
    // After successful creation the component calls handleNext internally;
    // wait for step 3 to appear.
    await waitFor(() =>
      expect(screen.getByText(/Configure email notifications/i)).toBeInTheDocument()
    );

    // Step 3 - fill and save SMTP
    fireEvent.change(screen.getByLabelText(/SMTP host/i), { target: { value: 'smtp.example.com' } });
    fireEvent.change(screen.getByLabelText(/From address/i), { target: { value: 'alerts@example.com' } });
    // Without a recipient the step refuses to save.
    await user.click(screen.getByRole('button', { name: /Save email settings/i }));
    expect(await screen.findByText(/at least one recipient is required/i)).toBeInTheDocument();
    expect(notificationChannelApi.create).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText(/Recipients/i), { target: { value: 'ops@example.com' } });
    await user.click(screen.getByRole('button', { name: /Save email settings/i }));
    await waitFor(() => expect(notificationChannelApi.create).toHaveBeenCalled());
    // Same canonical keys as the channel settings page.
    expect(vi.mocked(notificationChannelApi.create).mock.calls[0][0].config).toEqual({
      smtp_host: 'smtp.example.com',
      smtp_port: 587,
      smtp_from: 'alerts@example.com',
      to: 'ops@example.com',
      use_tls: true,
    });
    await waitFor(() =>
      expect(screen.getByText(/Connect an AI provider/i)).toBeInTheDocument()
    );

    // Step 4 - fill AI key
    fireEvent.change(screen.getByLabelText(/API key/i), { target: { value: 'sk-test123' } });
    await user.click(screen.getByRole('button', { name: /Connect AI provider/i }));
    await waitFor(() => expect(aiConfigApi.create).toHaveBeenCalled());
    await waitFor(() =>
      expect(screen.getByText(/You're all set/i)).toBeInTheDocument()
    );

    // Step 5 - add alert rules
    await user.click(screen.getByRole('button', { name: /Add starter alert rules/i }));
    await waitFor(() =>
      expect(sampleAlertRulesApi.createStarters).toHaveBeenCalled()
    );
    expect(screen.getByText(/Starter alert rules added/i)).toBeInTheDocument();

    // Finish
    await user.click(screen.getByRole('button', { name: /Finish/i }));
    await waitFor(() => expect(welcomeApi.markSeen).toHaveBeenCalled());
    expect(onClose).toHaveBeenCalled();
  });

  // ---- Test 4: Esc (onClose on Dialog) persists dismissed --------------------

  it('closing via Finish sets localStorage dismissed key', async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    render(<FirstRunWizard open={true} onClose={onClose} />);

    // Navigate to the last step
    await clickContinue(user); // to step 2
    await clickSkip(user); // to step 3
    await clickSkip(user); // to step 4
    await clickSkip(user); // to step 5 (last)
    expect(screen.getByRole('button', { name: /Finish/i })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Finish/i }));
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(localStorage.getItem('netmapper.first_run_dismissed')).toBe('1');
  });

  // ---- Test 5: wizard renders regardless of localStorage dismissed key -------

  it('wizard renders even when dismissed key is already set (App.tsx gates reopening)', () => {
    localStorage.setItem('netmapper.first_run_dismissed', '1');
    renderOpen();
    // The wizard itself does not read localStorage on mount - App.tsx is
    // responsible for not showing it again. Verify it still renders normally.
    expect(screen.getByText(/NETMapper Setup/i)).toBeInTheDocument();
  });

  // ---- Test 6: step 2 submit calls switchApi.create -------------------------

  it('step 2 submit calls switchApi.create with form values', async () => {
    const user = userEvent.setup();
    renderOpen();
    await clickContinue(user);

    await user.type(screen.getByLabelText(/Switch name/i), 'my-switch');
    await user.type(screen.getByLabelText(/Management IP/i), '192.168.1.1');
    await user.type(screen.getByLabelText(/SSH username/i), 'admin');
    await user.type(screen.getByLabelText(/SSH password/i), 'secret');
    await user.click(screen.getByRole('button', { name: /Add switch/i }));

    await waitFor(() =>
      expect(switchApi.create).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'my-switch',
          ip_address: '192.168.1.1',
          username: 'admin',
          password: 'secret',
        })
      )
    );
  });

  // ---- Test 7: step 2 shows error on create failure -------------------------

  it('step 2 shows error message when switchApi.create rejects', async () => {
    vi.mocked(switchApi.create).mockRejectedValue(new Error('Connection refused'));
    const user = userEvent.setup();
    renderOpen();
    await clickContinue(user);

    await user.type(screen.getByLabelText(/Switch name/i), 'bad');
    await user.type(screen.getByLabelText(/Management IP/i), '1.2.3.4');
    await user.type(screen.getByLabelText(/SSH username/i), 'u');
    await user.type(screen.getByLabelText(/SSH password/i), 'p');
    await user.click(screen.getByRole('button', { name: /Add switch/i }));

    await waitFor(() =>
      expect(screen.getByText(/Connection refused/i)).toBeInTheDocument()
    );
  });

  // ---- Test 8: step 5 alert rules button calls createStarters ---------------

  it('step 5 Add starter alert rules button calls sampleAlertRulesApi.createStarters', async () => {
    const user = userEvent.setup();
    renderOpen();
    // Navigate to step 5
    await clickContinue(user);
    await clickSkip(user);
    await clickSkip(user);
    await clickSkip(user);

    await user.click(screen.getByRole('button', { name: /Add starter alert rules/i }));
    await waitFor(() =>
      expect(sampleAlertRulesApi.createStarters).toHaveBeenCalledTimes(1)
    );
    expect(screen.getByText(/Starter alert rules added/i)).toBeInTheDocument();
  });

  // ---- Test 9: wizard does not open when open=false -------------------------

  it('does not render wizard content when open=false', () => {
    render(<FirstRunWizard open={false} onClose={vi.fn()} />);
    expect(screen.queryByText(/NETMapper Setup/i)).not.toBeInTheDocument();
  });
});

// Keyboard close test: MUI Dialog dispatches onClose when Escape is pressed on
// the role="dialog" element (not document). Use fireEvent on the dialog node.
describe('FirstRunWizard keyboard dismiss', () => {
  it('pressing Escape on the dialog element calls onClose', async () => {
    const onClose = vi.fn();
    render(<FirstRunWizard open={true} onClose={onClose} />);
    expect(screen.getByText(/NETMapper Setup/i)).toBeInTheDocument();

    // MUI Dialog listens for keydown on the dialog root element.
    const dialogEl = screen.getByRole('dialog');
    fireEvent.keyDown(dialogEl, { key: 'Escape', code: 'Escape', keyCode: 27 });
    await waitFor(() => expect(onClose).toHaveBeenCalled());
  });
});

describe('FirstRunWizard permissions', () => {
  it('leaves out the email step and starter rules for an operator', async () => {
    const user = userEvent.setup();
    render(<FirstRunWizard open={true} onClose={vi.fn()} />, { wrapper: asUser(OPERATOR) });

    // Operator: Welcome, Add a switch, Connect AI, Done.
    expect(screen.getByText('Add a switch')).toBeInTheDocument();
    expect(screen.getByText('Connect AI')).toBeInTheDocument();
    expect(screen.queryByText('Configure email')).not.toBeInTheDocument();

    await clickContinue(user); // -> Add a switch
    await clickSkip(user); // -> Connect AI
    await clickSkip(user); // -> Done
    expect(screen.getByRole('button', { name: /finish/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /add starter alert rules/i })).not.toBeInTheDocument();
  });

  it('keeps every step for an admin', () => {
    render(<FirstRunWizard open={true} onClose={vi.fn()} />, { wrapper: asUser(ADMIN) });
    expect(screen.getByText('Configure email')).toBeInTheDocument();
    expect(screen.getByText('Connect AI')).toBeInTheDocument();
  });
});
