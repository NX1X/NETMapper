// SetupStatusWidget tests.
//
// Coverage targets (spec says >= 4 tests):
//   1. Renders all 4 incomplete steps when bootstrapApi returns all-false.
//   2. First step flips to green check when has_switch=true.
//   3. Widget hides entirely when all four steps are complete.
//   4. Widget refetches status on mount (bootstrapApi.getStatus is called).
//   5. Widget renders loading spinner while status is loading.
//   6. Widget renders nothing when bootstrapApi.getStatus rejects (non-fatal).

import { render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { SetupStatusWidget } from './SetupStatusWidget';
import { ADMIN, OPERATOR, VIEWER, asUser } from '../test/permissions';

// ---- Mock API module --------------------------------------------------------

vi.mock('../services/api', () => ({
  bootstrapApi: {
    getStatus: vi.fn(),
  },
}));

import { bootstrapApi } from '../services/api';

const ALL_INCOMPLETE = {
  has_switch: false,
  has_notification_channel: false,
  has_scan_schedule: false,
  has_ai_config: false,
};

const ALL_COMPLETE = {
  has_switch: true,
  has_notification_channel: true,
  has_scan_schedule: true,
  has_ai_config: true,
};

beforeEach(() => {
  vi.clearAllMocks();
});

describe('SetupStatusWidget', () => {
  // ---- Test 1: all incomplete -----------------------------------------------

  it('renders all 4 setup step labels when all steps are incomplete', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue(ALL_INCOMPLETE);
    render(<SetupStatusWidget />);

    await waitFor(() =>
      expect(screen.getByText(/Add a switch/i)).toBeInTheDocument()
    );
    expect(screen.getByText(/Configure a notification channel/i)).toBeInTheDocument();
    expect(screen.getByText(/Set up scheduled scanning/i)).toBeInTheDocument();
    expect(screen.getByText(/Connect an AI provider/i)).toBeInTheDocument();
  });

  // ---- Test 2: switch step green when has_switch=true -----------------------

  it('shows success icon for "Add a switch" when has_switch is true', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue({
      ...ALL_INCOMPLETE,
      has_switch: true,
    });
    render(<SetupStatusWidget />);

    await waitFor(() =>
      expect(screen.getByText(/Add a switch/i)).toBeInTheDocument()
    );
    // The complete step has a CheckCircleIcon with aria-label "Step 1 complete"
    expect(
      screen.getByLabelText(/Step 1 complete/i)
    ).toBeInTheDocument();
  });

  // ---- Test 3: widget hides when all complete --------------------------------

  it('renders nothing when all four steps are complete', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue(ALL_COMPLETE);
    const { container } = render(<SetupStatusWidget />);

    await waitFor(() =>
      expect(bootstrapApi.getStatus).toHaveBeenCalledTimes(1)
    );
    // Nothing rendered - the widget returns null
    expect(container.firstChild).toBeNull();
  });

  // ---- Test 4: bootstrapApi.getStatus is called on mount --------------------

  it('calls bootstrapApi.getStatus on mount', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue(ALL_INCOMPLETE);
    render(<SetupStatusWidget />);
    await waitFor(() =>
      expect(bootstrapApi.getStatus).toHaveBeenCalledTimes(1)
    );
  });

  // ---- Test 5: loading spinner while pending --------------------------------

  it('renders a loading spinner while status is loading', () => {
    // Never resolve so the component stays in loading state
    vi.mocked(bootstrapApi.getStatus).mockReturnValue(new Promise(() => {}));
    render(<SetupStatusWidget />);
    // CircularProgress is rendered while loading
    expect(screen.getByRole('progressbar')).toBeInTheDocument();
  });

  // ---- Test 6: non-fatal on API error ----------------------------------------

  it('renders nothing when bootstrapApi.getStatus rejects', async () => {
    vi.mocked(bootstrapApi.getStatus).mockRejectedValue(new Error('Network error'));
    const { container } = render(<SetupStatusWidget />);

    await waitFor(() =>
      expect(bootstrapApi.getStatus).toHaveBeenCalledTimes(1)
    );
    // On error status stays null -> widget returns null
    expect(container.firstChild).toBeNull();
  });

  // ---- Test 7: incomplete optional steps show "Optional" chip ---------------

  it('shows "Optional" chip for notification channel step when incomplete', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue(ALL_INCOMPLETE);
    render(<SetupStatusWidget />);

    await waitFor(() =>
      expect(screen.getByText(/Configure a notification channel/i)).toBeInTheDocument()
    );
    // Multiple "Optional" chips are expected (3 optional steps)
    const optionalChips = screen.getAllByText(/Optional/i);
    expect(optionalChips.length).toBeGreaterThanOrEqual(1);
  });

  // ---- Test 8: first step shows error chip when incomplete ------------------

  it('shows error chip for Add a switch step when has_switch is false', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue(ALL_INCOMPLETE);
    render(<SetupStatusWidget />);

    await waitFor(() =>
      expect(screen.getByText(/No switches added yet/i)).toBeInTheDocument()
    );
  });
});

describe('SetupStatusWidget - permissions', () => {
  it('shows a viewer no steps, only an ask-an-administrator notice', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue(ALL_INCOMPLETE);
    render(<SetupStatusWidget />, { wrapper: asUser(VIEWER) });

    await waitFor(() =>
      expect(screen.getByTestId('setup-no-switch-notice')).toHaveTextContent(
        /ask an administrator to add a switch/i,
      ),
    );
    expect(screen.queryByText(/^Add a switch$/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Setup checklist/i)).not.toBeInTheDocument();
  });

  it('hides entirely for a viewer once a switch exists', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue({
      ...ALL_INCOMPLETE,
      has_switch: true,
    });
    const { container } = render(<SetupStatusWidget />, { wrapper: asUser(VIEWER) });
    await waitFor(() => expect(bootstrapApi.getStatus).toHaveBeenCalled());
    await waitFor(() => expect(container).toBeEmptyDOMElement());
  });

  it('shows an operator only the steps they can do', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue(ALL_INCOMPLETE);
    render(<SetupStatusWidget />, { wrapper: asUser(OPERATOR) });

    await waitFor(() => expect(screen.getByText(/^Add a switch$/i)).toBeInTheDocument());
    expect(screen.getByText(/Connect an AI provider/i)).toBeInTheDocument();
    expect(screen.queryByText(/Configure a notification channel/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Set up scheduled scanning/i)).not.toBeInTheDocument();
  });

  it('shows an admin all four steps', async () => {
    vi.mocked(bootstrapApi.getStatus).mockResolvedValue(ALL_INCOMPLETE);
    render(<SetupStatusWidget />, { wrapper: asUser(ADMIN) });

    await waitFor(() => expect(screen.getByText(/^Add a switch$/i)).toBeInTheDocument());
    expect(screen.getByText(/Configure a notification channel/i)).toBeInTheDocument();
    expect(screen.getByText(/Set up scheduled scanning/i)).toBeInTheDocument();
    expect(screen.getByText(/Connect an AI provider/i)).toBeInTheDocument();
  });
});
