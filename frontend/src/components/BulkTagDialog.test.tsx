// Tests for BulkTagDialog component.
// Bulk tag operations on Devices.

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import { ToastProvider } from './ToastProvider';
import { BulkTagDialog } from './BulkTagDialog';
import type { DevicesBulkTagResponse } from '../types';

const { mockBulkTag } = vi.hoisted(() => ({
  mockBulkTag: vi.fn(),
}));

vi.mock('../services/api', () => ({
  deviceBulkTagApi: {
    bulkTag: mockBulkTag,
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

const renderDialog = (
  open = true,
  selectedDeviceIds = [1, 2, 3],
  onClose = vi.fn(),
  onSuccess = vi.fn(),
) =>
  render(
    <ToastProvider>
      <BulkTagDialog
        open={open}
        selectedDeviceIds={selectedDeviceIds}
        onClose={onClose}
        onSuccess={onSuccess}
      />
    </ToastProvider>
  );

beforeEach(() => {
  vi.clearAllMocks();
});

describe('<BulkTagDialog /> - rendering', () => {
  it('renders the dialog when open=true', () => {
    renderDialog();
    expect(screen.getByRole('dialog')).toBeInTheDocument();
  });

  it('shows "Add tags" and "Remove tags" fields', () => {
    renderDialog();
    expect(screen.getByLabelText(/^add tags input$/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/^remove tags input$/i)).toBeInTheDocument();
  });

  it('does not render dialog content when open=false', () => {
    renderDialog(false);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });
});

describe('<BulkTagDialog /> - apply success', () => {
  it('calls bulkTag with parsed tags and calls onSuccess', async () => {
    const successResult: DevicesBulkTagResponse = { updated: 3, not_found: [] };
    mockBulkTag.mockResolvedValueOnce(successResult);
    const onSuccess = vi.fn();

    const user = userEvent.setup();
    renderDialog(true, [1, 2, 3], vi.fn(), onSuccess);

    await user.type(screen.getByLabelText(/^add tags input$/i), 'production, web');
    await user.click(screen.getByRole('button', { name: /^apply$/i }));

    await waitFor(() => {
      expect(mockBulkTag).toHaveBeenCalledWith(
        expect.objectContaining({
          device_ids: [1, 2, 3],
          add_tags: ['production', 'web'],
        }),
      );
      expect(onSuccess).toHaveBeenCalledWith(successResult);
    });
  });

  it('shows success toast "Updated N devices." after apply', async () => {
    mockBulkTag.mockResolvedValueOnce({ updated: 5, not_found: [] });

    const user = userEvent.setup();
    renderDialog();

    await user.type(screen.getByLabelText(/^add tags input$/i), 'edge');
    await user.click(screen.getByRole('button', { name: /^apply$/i }));

    await waitFor(() => {
      expect(screen.getByText(/updated 5 devices\./i)).toBeInTheDocument();
    });
  });
});

describe('<BulkTagDialog /> - validation errors', () => {
  it('shows error when both fields are empty and Apply is clicked', async () => {
    const user = userEvent.setup();
    renderDialog();

    await user.click(screen.getByRole('button', { name: /^apply$/i }));

    expect(screen.getByText(/at least one tag/i)).toBeInTheDocument();
    expect(mockBulkTag).not.toHaveBeenCalled();
  });

  it('surfaces 422 backend detail in an Alert', async () => {
    const { ApiError } = await import('../services/api');
    mockBulkTag.mockRejectedValueOnce(
      new ApiError('Tag validation failed', 422, { detail: 'Invalid tag: "bad tag!"' }),
    );

    const user = userEvent.setup();
    renderDialog();

    await user.type(screen.getByLabelText(/^add tags input$/i), 'bad tag!');
    await user.click(screen.getByRole('button', { name: /^apply$/i }));

    await waitFor(() => {
      expect(screen.getByText(/invalid tag.*bad tag!/i)).toBeInTheDocument();
    });
  });
});

describe('<BulkTagDialog /> - cancel', () => {
  it('calls onClose when Cancel is clicked', async () => {
    const onClose = vi.fn();
    const user = userEvent.setup();
    renderDialog(true, [1], onClose);

    await user.click(screen.getByRole('button', { name: /cancel/i }));
    expect(onClose).toHaveBeenCalled();
  });
});
