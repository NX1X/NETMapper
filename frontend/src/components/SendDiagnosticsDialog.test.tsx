// Unit tests for SendDiagnosticsDialog.
//
// Covers: dialog opens and renders summary + description field, copy button
// is wired to navigator.clipboard, the send button is a mailto to the
// operator support email when configured and a GitHub issues link otherwise,
// and close button fires onClose.

import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../services/api', () => ({
  authApi: {
    me: vi.fn().mockResolvedValue({ role: 'operator' }),
  },
  adminApi: {
    getSystem: vi.fn().mockResolvedValue({ version: '0.1.0-test' }),
  },
}));

// Mock useOrganization so each test controls the operator support email.
const mockUseOrganization = vi.fn();
vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => mockUseOrganization(),
}));

import { SendDiagnosticsDialog } from './SendDiagnosticsDialog';

function setSupportEmail(email: string | null) {
  mockUseOrganization.mockReturnValue({
    profile: email
      ? {
          name: 'Acme Corp',
          support_email: email,
          support_url: null,
          logo_url: null,
          accent_color: null,
          timezone: null,
          locale: null,
          address: null,
          updated_at: null,
        }
      : null,
    loading: false,
    error: null,
    refresh: vi.fn(),
  });
}

// Clipboard is not available in jsdom; install a configurable spy so that
// userEvent.setup() can redefine it without throwing "Cannot redefine property".
const mockWriteText = vi.fn().mockResolvedValue(undefined);
Object.defineProperty(navigator, 'clipboard', {
  value: { writeText: mockWriteText },
  configurable: true,
  writable: true,
});

describe('<SendDiagnosticsDialog />', () => {
  const onClose = vi.fn();

  beforeEach(() => {
    onClose.mockClear();
    mockWriteText.mockClear();
    setSupportEmail(null);
  });

  afterEach(() => {
    vi.clearAllMocks();
  });

  it('renders the dialog title when open', async () => {
    render(
      <SendDiagnosticsDialog
        open={true}
        onClose={onClose}
        recentErrors={[]}
      />
    );
    expect(screen.getByText('Send diagnostics')).toBeInTheDocument();
  });

  it('renders the diagnostic summary textarea', async () => {
    render(
      <SendDiagnosticsDialog
        open={true}
        onClose={onClose}
        recentErrors={[]}
      />
    );
    const textarea = screen.getByLabelText('diagnostic summary');
    expect(textarea).toBeInTheDocument();
  });

  it('renders the description textarea', () => {
    render(
      <SendDiagnosticsDialog
        open={true}
        onClose={onClose}
        recentErrors={[]}
      />
    );
    expect(screen.getByLabelText('issue description')).toBeInTheDocument();
  });

  it('copy button triggers navigator.clipboard.writeText', async () => {
    render(
      <SendDiagnosticsDialog
        open={true}
        onClose={onClose}
        recentErrors={['test error']}
      />
    );
    // Wait for the async fetchDiagInfo to resolve before clicking Copy so the
    // summary contains "Diagnostic report" rather than "Loading diagnostic info...".
    await waitFor(() => {
      const textarea = screen.getByLabelText('diagnostic summary') as HTMLTextAreaElement;
      expect(textarea.value).toContain('Diagnostic report');
    });
    const copyBtn = screen.getByRole('button', { name: /copy diagnostics to clipboard/i });
    // Use fireEvent instead of userEvent to avoid userEvent overriding the
    // clipboard stub with its own internal mock.
    fireEvent.click(copyBtn);
    expect(mockWriteText).toHaveBeenCalledTimes(1);
    const written = mockWriteText.mock.calls[0][0] as string;
    expect(written).toContain('Diagnostic report');
  });

  it('Email support button builds a mailto to the operator email when configured', async () => {
    setSupportEmail('support@acme.example');
    const user = userEvent.setup();
    const originalLocation = window.location;
    Object.defineProperty(window, 'location', {
      configurable: true,
      writable: true,
      value: { href: '' },
    });
    render(
      <SendDiagnosticsDialog
        open={true}
        onClose={onClose}
        recentErrors={[]}
      />
    );
    expect(
      screen.queryByRole('button', { name: /open a github issue/i })
    ).not.toBeInTheDocument();
    const emailBtn = screen.getByRole('button', {
      name: /email diagnostics to support/i,
    });
    await user.click(emailBtn);
    expect(window.location.href).toContain('mailto:support@acme.example');
    expect(window.location.href).toContain('subject=');
    expect(window.location.href).toContain('body=');
    Object.defineProperty(window, 'location', {
      configurable: true,
      writable: true,
      value: originalLocation,
    });
  });

  it('shows "Open a GitHub issue" instead of email when no operator email is set', async () => {
    const user = userEvent.setup();
    const openSpy = vi.spyOn(window, 'open').mockImplementation(() => null);
    render(
      <SendDiagnosticsDialog
        open={true}
        onClose={onClose}
        recentErrors={[]}
      />
    );
    expect(
      screen.queryByRole('button', { name: /email diagnostics to support/i })
    ).not.toBeInTheDocument();
    expect(document.body.innerHTML).not.toMatch(/mailto:|@nx1xlab\.dev/);
    const issueBtn = screen.getByRole('button', { name: /open a github issue/i });
    await user.click(issueBtn);
    expect(openSpy).toHaveBeenCalledWith(
      'https://github.com/NX1X/NETMapper/issues',
      '_blank',
      'noopener,noreferrer'
    );
    openSpy.mockRestore();
  });

  it('close button calls onClose', async () => {
    const user = userEvent.setup();
    render(
      <SendDiagnosticsDialog
        open={true}
        onClose={onClose}
        recentErrors={[]}
      />
    );
    await user.click(screen.getByRole('button', { name: /^close$/i }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('shows recent errors in the summary', async () => {
    render(
      <SendDiagnosticsDialog
        open={true}
        onClose={onClose}
        recentErrors={['my error', 'another error']}
      />
    );
    await waitFor(() => {
      const textarea = screen.getByLabelText('diagnostic summary') as HTMLTextAreaElement;
      expect(textarea.value).toContain('my error');
      expect(textarea.value).toContain('another error');
    });
  });

  it('does not render when closed', () => {
    render(
      <SendDiagnosticsDialog
        open={false}
        onClose={onClose}
        recentErrors={[]}
      />
    );
    expect(screen.queryByText('Send diagnostics')).not.toBeInTheDocument();
  });
});
