// MaintenanceWindowsAdmin tests
//
// Coverage:
//   - Renders empty state when list is empty.
//   - Renders grid rows when API returns windows.
//   - Clicking "Add window" opens the dialog.
//   - Filling the form and clicking Save calls maintenanceWindowsApi.create.
//   - Edit button opens dialog pre-populated with row data.
//   - Clicking Delete shows confirm dialog; confirming calls maintenanceWindowsApi.remove.
//   - Error state renders with a Retry button when usePolling.error is set.

import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import MaintenanceWindowsAdmin from './MaintenanceWindowsAdmin';
import { ToastProvider } from '../components/ToastProvider';

// ---------------------------------------------------------------------------
// Mock the API module
// ---------------------------------------------------------------------------
vi.mock('../services/api', () => ({
  maintenanceWindowsApi: {
    list: vi.fn(),
    active: vi.fn(),
    create: vi.fn(),
    update: vi.fn(),
    remove: vi.fn(),
  },
}));

// Mock usePolling so tests run synchronously without real timers.
vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

import { usePolling } from '../hooks/usePolling';
import { maintenanceWindowsApi } from '../services/api';

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const MOCK_WINDOW = {
  id: 1,
  name: 'Weekly patching',
  starts_at: '2026-07-01T02:00:00Z',
  ends_at: '2026-07-01T06:00:00Z',
  recurrence: 'weekly',
  suppress_alerts: true,
  suppress_anomaly_scoring: true,
  suppress_telemetry_ping: false,
  notes: 'Scheduled weekly patching window.',
  created_at: '2026-06-01T00:00:00Z',
  created_by_user_id: 1,
};

const MOCK_REFETCH = vi.fn();

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function renderComponent() {
  return render(
    <ToastProvider>
      <MaintenanceWindowsAdmin />
    </ToastProvider>,
  );
}

afterEach(() => {
  vi.clearAllMocks();
});

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('<MaintenanceWindowsAdmin />', () => {
  describe('empty state', () => {
    beforeEach(() => {
      vi.mocked(usePolling).mockReturnValue({
        data: [],
        loading: false,
        error: null,
        refetch: MOCK_REFETCH,
      });
    });

    it('renders empty state when list is empty', () => {
      renderComponent();
      expect(screen.getByTestId('empty-state')).toBeDefined();
      expect(screen.getByText(/no maintenance windows/i)).toBeDefined();
    });

    it('shows the "Add window" button in the empty state CTA', () => {
      renderComponent();
      // There are two "Add window" buttons when empty: toolbar + empty-state CTA.
      const addBtns = screen.getAllByRole('button', { name: /^add window$/i });
      expect(addBtns.length).toBeGreaterThanOrEqual(1);
    });
  });

  describe('grid with data', () => {
    beforeEach(() => {
      vi.mocked(usePolling).mockReturnValue({
        data: [MOCK_WINDOW],
        loading: false,
        error: null,
        refetch: MOCK_REFETCH,
      });
    });

    it('renders the DataGrid when windows are returned', () => {
      renderComponent();
      expect(screen.getByTestId('maintenance-windows-grid')).toBeDefined();
    });

    it('renders the window name in the grid', () => {
      renderComponent();
      const cells = screen.getAllByText('Weekly patching');
      expect(cells.length).toBeGreaterThan(0);
    });

    it('renders the recurrence value', () => {
      renderComponent();
      // "weekly" appears in the grid row
      const weekly = screen.getAllByText('weekly');
      expect(weekly.length).toBeGreaterThan(0);
    });

    it('renders suppression chips for active suppressions', () => {
      renderComponent();
      // suppress_alerts=true + suppress_anomaly_scoring=true -> two chips
      expect(screen.getByText('Alerts')).toBeDefined();
      expect(screen.getByText('Anomaly')).toBeDefined();
    });
  });

  describe('"Add window" flow', () => {
    beforeEach(() => {
      vi.mocked(usePolling).mockReturnValue({
        data: [],
        loading: false,
        error: null,
        refetch: MOCK_REFETCH,
      });
    });

    it('opens dialog when "Add window" button is clicked', async () => {
      renderComponent();
      // Use the first "Add window" button (toolbar); the empty state CTA is the second.
      const addBtns = screen.getAllByRole('button', { name: /^add window$/i });
      await userEvent.click(addBtns[0]);
      await waitFor(() => {
        expect(screen.getByRole('dialog')).toBeDefined();
      });
      expect(screen.getByText('Add Maintenance Window')).toBeDefined();
    });

    it('calls maintenanceWindowsApi.create with the right body on save', async () => {
      vi.mocked(maintenanceWindowsApi.create).mockResolvedValue({
        ...MOCK_WINDOW,
        id: 99,
        name: 'Test window',
        recurrence: 'none',
      });

      renderComponent();
      const addBtns = screen.getAllByRole('button', { name: /^add window$/i });
      await userEvent.click(addBtns[0]);

      await waitFor(() => {
        expect(screen.getByRole('dialog')).toBeDefined();
      });

      const dialog = screen.getByRole('dialog');

      // Fill name
      await userEvent.type(within(dialog).getByLabelText('Name'), 'Test window');

      // Fill starts_at - find by label text
      const startsInput = within(dialog).getByLabelText('Starts at');
      await userEvent.clear(startsInput);
      await userEvent.type(startsInput, '2026-08-01T09:00');

      // Fill ends_at
      const endsInput = within(dialog).getByLabelText('Ends at');
      await userEvent.clear(endsInput);
      await userEvent.type(endsInput, '2026-08-01T11:00');

      // Click Save
      await userEvent.click(
        within(dialog).getByRole('button', { name: /add window/i }),
      );

      await waitFor(() => {
        expect(maintenanceWindowsApi.create).toHaveBeenCalledWith(
          expect.objectContaining({
            name: 'Test window',
            suppress_alerts: true,
            suppress_anomaly_scoring: true,
          }),
        );
      });
    });
  });

  describe('Edit flow', () => {
    beforeEach(() => {
      vi.mocked(usePolling).mockReturnValue({
        data: [MOCK_WINDOW],
        loading: false,
        error: null,
        refetch: MOCK_REFETCH,
      });
    });

    it('opens Edit dialog pre-populated with row data', async () => {
      renderComponent();

      // Click the edit button for the first row
      const editBtn = screen.getByRole('button', { name: /edit weekly patching/i });
      await userEvent.click(editBtn);

      await waitFor(() => {
        expect(screen.getByRole('dialog')).toBeDefined();
      });

      const dialog = screen.getByRole('dialog');
      expect(screen.getByText('Edit Maintenance Window')).toBeDefined();

      // The name field should be pre-filled
      const nameInput = within(dialog).getByLabelText('Name') as HTMLInputElement;
      expect(nameInput.value).toBe('Weekly patching');
    });

    it('calls maintenanceWindowsApi.update on save in edit mode', async () => {
      vi.mocked(maintenanceWindowsApi.update).mockResolvedValue({
        ...MOCK_WINDOW,
        name: 'Updated name',
      });

      renderComponent();

      await userEvent.click(
        screen.getByRole('button', { name: /edit weekly patching/i }),
      );

      await waitFor(() => {
        expect(screen.getByRole('dialog')).toBeDefined();
      });

      const dialog = screen.getByRole('dialog');

      // Clear and retype the name
      const nameInput = within(dialog).getByLabelText('Name');
      await userEvent.clear(nameInput);
      await userEvent.type(nameInput, 'Updated name');

      await userEvent.click(
        within(dialog).getByRole('button', { name: /save changes/i }),
      );

      await waitFor(() => {
        expect(maintenanceWindowsApi.update).toHaveBeenCalledWith(
          MOCK_WINDOW.id,
          expect.objectContaining({ name: 'Updated name' }),
        );
      });
    });
  });

  describe('Delete flow', () => {
    beforeEach(() => {
      vi.mocked(usePolling).mockReturnValue({
        data: [MOCK_WINDOW],
        loading: false,
        error: null,
        refetch: MOCK_REFETCH,
      });
    });

    it('shows confirm dialog when Delete button is clicked', async () => {
      renderComponent();

      await userEvent.click(
        screen.getByRole('button', { name: /delete weekly patching/i }),
      );

      await waitFor(() => {
        expect(screen.getByRole('dialog')).toBeDefined();
      });

      // "Delete maintenance window" appears in both the dialog title and content.
      expect(screen.getAllByText(/delete maintenance window/i).length).toBeGreaterThan(0);
      // "weekly patching" appears in the confirm dialog body (case-insensitive).
      expect(screen.getAllByText(/weekly patching/i).length).toBeGreaterThan(0);
    });

    it('calls maintenanceWindowsApi.remove after confirm', async () => {
      vi.mocked(maintenanceWindowsApi.remove).mockResolvedValue(undefined);

      renderComponent();

      await userEvent.click(
        screen.getByRole('button', { name: /delete weekly patching/i }),
      );

      await waitFor(() => {
        expect(screen.getByRole('dialog')).toBeDefined();
      });

      // Confirm delete
      await userEvent.click(screen.getByRole('button', { name: /^delete$/i }));

      await waitFor(() => {
        expect(maintenanceWindowsApi.remove).toHaveBeenCalledWith(MOCK_WINDOW.id);
      });
    });

    it('does NOT call remove when Cancel is clicked', async () => {
      renderComponent();

      await userEvent.click(
        screen.getByRole('button', { name: /delete weekly patching/i }),
      );

      await waitFor(() => {
        expect(screen.getByRole('dialog')).toBeDefined();
      });

      await userEvent.click(screen.getByRole('button', { name: /^cancel$/i }));

      await waitFor(() => {
        expect(screen.queryByRole('dialog')).toBeNull();
      });

      expect(maintenanceWindowsApi.remove).not.toHaveBeenCalled();
    });
  });

  describe('Error state', () => {
    it('renders error EmptyState with Retry button when usePolling returns error', () => {
      vi.mocked(usePolling).mockReturnValue({
        data: null,
        loading: false,
        error: new Error('Network error'),
        refetch: MOCK_REFETCH,
      });

      renderComponent();

      expect(screen.getByTestId('error-state')).toBeDefined();
      expect(screen.getByText(/failed to load maintenance windows/i)).toBeDefined();

      const retryBtn = screen.getByRole('button', { name: /retry/i });
      expect(retryBtn).toBeDefined();
    });

    it('Retry button calls refetch', async () => {
      vi.mocked(usePolling).mockReturnValue({
        data: null,
        loading: false,
        error: new Error('Network error'),
        refetch: MOCK_REFETCH,
      });

      renderComponent();

      await userEvent.click(screen.getByRole('button', { name: /retry/i }));
      expect(MOCK_REFETCH).toHaveBeenCalledTimes(1);
    });
  });
});
