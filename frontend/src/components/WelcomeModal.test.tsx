// Vitest unit tests for WelcomeModal.
//
// Coverage targets (min 5 tests):
//   1. Renders product intro + all 3 onboarding steps when open=true
//   2. "Don't show again" calls welcomeApi.markSeen then closes
//   3. "Skip" closes without calling markSeen
//   4. "Go to Switches" button navigates to switches and closes the modal
//   5. Modal does not render its content when open=false
//   6. "Open Topology" button navigates to topology and closes
//   7. "Don't show again" still closes if markSeen throws

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { WelcomeModal } from './WelcomeModal';
import { ADMIN, VIEWER, asUser } from '../test/permissions';

// ---------------------------------------------------------------------------
// Mocks
// ---------------------------------------------------------------------------

const { mockMarkSeen } = vi.hoisted(() => ({
  mockMarkSeen: vi.fn(),
}));

vi.mock('../services/api', () => ({
  welcomeApi: {
    status: vi.fn().mockResolvedValue({ welcome_seen: false }),
    markSeen: mockMarkSeen,
  },
}));

afterEach(() => {
  vi.clearAllMocks();
});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function renderModal(props: {
  open?: boolean;
  onClose?: () => void;
  onNavigate?: (page: string) => void;
}) {
  const onClose = props.onClose ?? vi.fn();
  const onNavigate = props.onNavigate ?? vi.fn();
  render(
    <WelcomeModal
      open={props.open ?? true}
      onClose={onClose}
      onNavigate={onNavigate}
    />
  );
  return { onClose, onNavigate };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('<WelcomeModal />', () => {
  it('renders the product intro and all 3 onboarding steps when open', () => {
    renderModal({ open: true });

    // Product intro
    expect(
      screen.getByText(/netmapper discovers switches, builds a live topology/i)
    ).toBeInTheDocument();

    // Step 1 - Add your first switch (numbered heading uniquely identifies)
    expect(screen.getByText(/1\. add your first switch/i)).toBeInTheDocument();

    // Step 2 - Run a scan (phrase appears in body intro + step heading; pick the heading)
    expect(screen.getByText(/2\. run a scan/i)).toBeInTheDocument();

    // Step 3 - See the topology
    expect(screen.getByText(/3\. see the topology/i)).toBeInTheDocument();

    // Documentation link
    expect(screen.getByRole('link', { name: /documentation/i })).toBeInTheDocument();
  });

  it('"Don\'t show again" calls markSeen and closes the modal', async () => {
    mockMarkSeen.mockResolvedValueOnce(undefined);
    const user = userEvent.setup();
    const { onClose } = renderModal({ open: true });

    await user.click(screen.getByRole('button', { name: /don't show again/i }));

    await waitFor(() => {
      expect(mockMarkSeen).toHaveBeenCalledTimes(1);
    });
    await waitFor(() => {
      expect(onClose).toHaveBeenCalledTimes(1);
    });
  });

  it('"Skip" closes without calling markSeen', async () => {
    const user = userEvent.setup();
    const { onClose } = renderModal({ open: true });

    await user.click(screen.getByRole('button', { name: /skip welcome/i }));

    expect(mockMarkSeen).not.toHaveBeenCalled();
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('"Go to Switches" navigates to switches and closes the modal', async () => {
    const user = userEvent.setup();
    const { onClose, onNavigate } = renderModal({ open: true });

    await user.click(screen.getByRole('button', { name: /go to switches/i }));

    expect(onNavigate).toHaveBeenCalledWith('switches');
    expect(onClose).toHaveBeenCalledTimes(1);
    // markSeen should NOT be called by navigation
    expect(mockMarkSeen).not.toHaveBeenCalled();
  });

  it('modal does not render its content when open=false', () => {
    renderModal({ open: false });

    // MUI Dialog with open=false should not render the dialog content into the DOM.
    expect(screen.queryByText(/netmapper discovers switches/i)).not.toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('"Open Topology" navigates to topology and closes', async () => {
    const user = userEvent.setup();
    const { onClose, onNavigate } = renderModal({ open: true });

    await user.click(screen.getByRole('button', { name: /open topology/i }));

    expect(onNavigate).toHaveBeenCalledWith('topology');
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('"Don\'t show again" still closes if markSeen throws', async () => {
    // Verify the error-handling path in handleDontShowAgain: if POST fails,
    // the modal should still close so the user is not stuck.
    mockMarkSeen.mockRejectedValueOnce(new Error('network error'));
    const user = userEvent.setup();
    const { onClose } = renderModal({ open: true });

    await user.click(screen.getByRole('button', { name: /don't show again/i }));

    await waitFor(() => {
      expect(onClose).toHaveBeenCalledTimes(1);
    });
  });

  it('Documentation link points to the NETMapper GitHub repo', () => {
    renderModal({ open: true });
    const docLink = screen.getByRole('link', { name: /documentation/i });
    expect(docLink).toHaveAttribute('href', 'https://github.com/NX1X/NETMapper');
    expect(docLink).toHaveAttribute('target', '_blank');
  });
});

describe('WelcomeModal - permissions', () => {
  it('does not tell a viewer to add a switch or run a scan', () => {
    render(<WelcomeModal open onClose={vi.fn()} onNavigate={vi.fn()} />, {
      wrapper: asUser(VIEWER),
    });
    expect(screen.getByText(/1\. browse the switches/i)).toBeInTheDocument();
    expect(screen.getByText(/2\. follow the scans/i)).toBeInTheDocument();
    expect(screen.queryByText(/add your first switch/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/2\. run a scan/i)).not.toBeInTheDocument();
    // Navigation stays: Switches is a read-only page.
    expect(screen.getByRole('button', { name: /go to switches/i })).toBeInTheDocument();
  });

  it('gives an admin the set-up steps', () => {
    render(<WelcomeModal open onClose={vi.fn()} onNavigate={vi.fn()} />, {
      wrapper: asUser(ADMIN),
    });
    expect(screen.getByText(/add your first switch/i)).toBeInTheDocument();
    expect(screen.getByText(/2\. run a scan/i)).toBeInTheDocument();
  });
});
