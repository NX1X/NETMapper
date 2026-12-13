// Tests for AIChatExportButton component.
// HTML export download button.

import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import { ToastProvider } from './ToastProvider';
import { AIChatExportButton } from './AIChatExportButton';

// ---------------------------------------------------------------------------
// Mock the API module so no real fetch calls are made.
// ---------------------------------------------------------------------------
const { mockExportHtml } = vi.hoisted(() => ({
  mockExportHtml: vi.fn(),
}));

vi.mock('../services/api', () => ({
  aiChatApi: {
    exportHtml: mockExportHtml,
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

// ---------------------------------------------------------------------------
// Mock URL.createObjectURL / revokeObjectURL - jsdom does not implement them.
// ---------------------------------------------------------------------------
const mockCreateObjectURL = vi.fn(() => 'blob:mock-url');
const mockRevokeObjectURL = vi.fn();

beforeEach(() => {
  vi.clearAllMocks();
  vi.stubGlobal('URL', {
    ...URL,
    createObjectURL: mockCreateObjectURL,
    revokeObjectURL: mockRevokeObjectURL,
  });
});

// ---------------------------------------------------------------------------
// Render helper
// ---------------------------------------------------------------------------
const renderButton = (conversationId = 42, title: string | null = null) =>
  render(
    <ToastProvider>
      <AIChatExportButton conversationId={conversationId} title={title} />
    </ToastProvider>,
  );

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
describe('<AIChatExportButton /> - rendering', () => {
  it('renders the download button', () => {
    renderButton();
    expect(screen.getByRole('button', { name: /^download html$/i })).toBeInTheDocument();
  });

  it('button is enabled initially', () => {
    renderButton();
    expect(screen.getByRole('button', { name: /^download html$/i })).not.toBeDisabled();
  });
});

describe('<AIChatExportButton /> - download success', () => {
  it('calls exportHtml with the correct conversation id', async () => {
    const blob = new Blob(['<html></html>'], { type: 'text/html' });
    mockExportHtml.mockResolvedValueOnce(blob);

    const user = userEvent.setup();
    renderButton(99);

    await user.click(screen.getByRole('button', { name: /^download html$/i }));

    await waitFor(() => {
      expect(mockExportHtml).toHaveBeenCalledWith(99);
    });
  });

  it('creates and revokes an object URL on success', async () => {
    const blob = new Blob(['<html></html>'], { type: 'text/html' });
    mockExportHtml.mockResolvedValueOnce(blob);

    const user = userEvent.setup();
    renderButton();

    await user.click(screen.getByRole('button', { name: /^download html$/i }));

    await waitFor(() => {
      expect(mockCreateObjectURL).toHaveBeenCalledWith(blob);
      expect(mockRevokeObjectURL).toHaveBeenCalledWith('blob:mock-url');
    });
  });

  it('shows success toast after download', async () => {
    const blob = new Blob(['<html></html>'], { type: 'text/html' });
    mockExportHtml.mockResolvedValueOnce(blob);

    const user = userEvent.setup();
    renderButton();

    await user.click(screen.getByRole('button', { name: /^download html$/i }));

    await waitFor(() => {
      expect(screen.getByText(/conversation downloaded/i)).toBeInTheDocument();
    });
  });

  it('uses sanitised title in filename when title is provided', async () => {
    const blob = new Blob(['<html></html>'], { type: 'text/html' });
    mockExportHtml.mockResolvedValueOnce(blob);

    // Spy on createElement to capture the anchor's download attribute.
    const anchors: HTMLAnchorElement[] = [];
    const origCreate = document.createElement.bind(document);
    vi.spyOn(document, 'createElement').mockImplementation((tag: string) => {
      const el = origCreate(tag);
      if (tag === 'a') {
        anchors.push(el as HTMLAnchorElement);
        vi.spyOn(el as HTMLAnchorElement, 'click').mockImplementation(() => undefined);
      }
      return el;
    });

    const user = userEvent.setup();
    renderButton(7, 'My Network Report!');

    await user.click(screen.getByRole('button', { name: /^download html$/i }));

    await waitFor(() => {
      expect(mockExportHtml).toHaveBeenCalled();
    });

    // At least one anchor should have a download attr containing a sanitised title
    const downloadAttr = anchors[0]?.download ?? '';
    expect(downloadAttr).toMatch(/my-network-report/);

    vi.restoreAllMocks();
  });

  it('falls back to conversation id in filename when title is null', async () => {
    const blob = new Blob(['<html></html>'], { type: 'text/html' });
    mockExportHtml.mockResolvedValueOnce(blob);

    const anchors: HTMLAnchorElement[] = [];
    const origCreate = document.createElement.bind(document);
    vi.spyOn(document, 'createElement').mockImplementation((tag: string) => {
      const el = origCreate(tag);
      if (tag === 'a') {
        anchors.push(el as HTMLAnchorElement);
        vi.spyOn(el as HTMLAnchorElement, 'click').mockImplementation(() => undefined);
      }
      return el;
    });

    const user = userEvent.setup();
    renderButton(42, null);

    await user.click(screen.getByRole('button', { name: /^download html$/i }));

    await waitFor(() => {
      expect(mockExportHtml).toHaveBeenCalled();
    });

    const downloadAttr = anchors[0]?.download ?? '';
    expect(downloadAttr).toMatch(/conversation-42/);

    vi.restoreAllMocks();
  });
});

describe('<AIChatExportButton /> - error handling', () => {
  it('shows error toast when export fails', async () => {
    mockExportHtml.mockRejectedValueOnce(new Error('Export failed: 500'));

    const user = userEvent.setup();
    renderButton();

    await user.click(screen.getByRole('button', { name: /^download html$/i }));

    await waitFor(() => {
      expect(screen.getByText(/export failed: 500/i)).toBeInTheDocument();
    });
  });

  it('re-enables the button after an error', async () => {
    mockExportHtml.mockRejectedValueOnce(new Error('Network error'));

    const user = userEvent.setup();
    renderButton();

    await user.click(screen.getByRole('button', { name: /^download html$/i }));

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /^download html$/i })).not.toBeDisabled();
    });
  });
});
