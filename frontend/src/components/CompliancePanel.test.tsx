// Unit tests for CompliancePanel.
//
// Coverage:
//   1. Renders the card with the title and both buttons.
//   2. "Download HTML" calls complianceApi.downloadHtml and triggers a download.
//   3. "View JSON" calls complianceApi.json and renders the JSON response.
//   4. The days field is passed through to both API calls.
//   5. Errors from API calls surface as error toasts.

import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CompliancePanel } from './CompliancePanel';
import type { ComplianceReportJson } from '../types';

// ---------------------------------------------------------------------------
// Hoisted mocks
// ---------------------------------------------------------------------------

const { mockDownloadHtml, mockJson, mockPushToast } = vi.hoisted(() => ({
  mockDownloadHtml: vi.fn(),
  mockJson: vi.fn(),
  mockPushToast: vi.fn(),
}));

vi.mock('../services/api', () => ({
  complianceApi: {
    downloadHtml: mockDownloadHtml,
    json: mockJson,
  },
}));

vi.mock('../hooks/useToast', () => ({
  useToast: () => mockPushToast,
}));

// jsdom does not implement URL.createObjectURL / revokeObjectURL
const createObjectURLMock = vi.fn(() => 'blob:test-url');
const revokeObjectURLMock = vi.fn();
vi.stubGlobal('URL', {
  createObjectURL: createObjectURLMock,
  revokeObjectURL: revokeObjectURLMock,
});

afterEach(() => {
  vi.clearAllMocks();
});

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------

const fakeReport: ComplianceReportJson = {
  generated_at: '2026-06-13T12:00:00Z',
  compliance_mode: 'hipaa',
  window_days: 30,
  org_name: 'ACME Corp',
  license: {
    state: 'active',
    customer: 'ACME',
    expires_at: '2027-01-01',
    days_remaining: 200,
  },
  retention: {
    retention_days: 365,
    data_residency_region: 'us-east-1',
    data_export_format: 'csv',
    notifications_per_hour_cap: 10,
  },
  rbac: {
    roles: [
      { name: 'admin', description: 'Full access', permission_count: 42 },
    ],
  },
  audit: {
    window_start: '2026-05-14T00:00:00Z',
    window_end: '2026-06-13T00:00:00Z',
    total_in_window: 150,
    rows_shown: 50,
    rows: [],
  },
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('<CompliancePanel />', () => {
  it('renders the card with title and both action buttons', () => {
    render(<CompliancePanel />);

    expect(screen.getByTestId('compliance-panel')).toBeInTheDocument();
    expect(screen.getByText(/compliance evidence report/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^download html$/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^view json$/i })).toBeInTheDocument();
  });

  it('clicking "Download HTML" calls complianceApi.downloadHtml with no days by default', async () => {
    const user = userEvent.setup();
    mockDownloadHtml.mockResolvedValueOnce(new Blob(['<html></html>'], { type: 'text/html' }));

    render(<CompliancePanel />);

    await user.click(screen.getByRole('button', { name: /^download html$/i }));

    await waitFor(() => {
      expect(mockDownloadHtml).toHaveBeenCalledWith(undefined);
    });
    expect(createObjectURLMock).toHaveBeenCalled();
    expect(revokeObjectURLMock).toHaveBeenCalled();
    expect(mockPushToast).toHaveBeenCalledWith(
      'Compliance report downloaded',
      'success',
    );
  });

  it('passes the days value to downloadHtml when set', async () => {
    const user = userEvent.setup();
    mockDownloadHtml.mockResolvedValueOnce(new Blob(['<html></html>'], { type: 'text/html' }));

    render(<CompliancePanel />);

    const daysInput = screen.getByLabelText(/days override/i);
    await user.clear(daysInput);
    await user.type(daysInput, '90');

    await user.click(screen.getByRole('button', { name: /^download html$/i }));

    await waitFor(() => {
      expect(mockDownloadHtml).toHaveBeenCalledWith(90);
    });
  });

  it('clicking "View JSON" calls complianceApi.json and renders the response', async () => {
    const user = userEvent.setup();
    mockJson.mockResolvedValueOnce(fakeReport);

    render(<CompliancePanel />);

    await user.click(screen.getByRole('button', { name: /^view json$/i }));

    await waitFor(() => {
      expect(mockJson).toHaveBeenCalledWith(undefined);
    });
    // The JSON pre block should appear with content from the report
    await waitFor(() => {
      expect(screen.getByText(/ACME Corp/)).toBeInTheDocument();
    });
    expect(mockPushToast).toHaveBeenCalledWith(
      'Compliance JSON loaded',
      'success',
    );
  });

  it('passes the days value to json when set', async () => {
    const user = userEvent.setup();
    mockJson.mockResolvedValueOnce(fakeReport);

    render(<CompliancePanel />);

    const daysInput = screen.getByLabelText(/days override/i);
    await user.clear(daysInput);
    await user.type(daysInput, '365');

    await user.click(screen.getByRole('button', { name: /^view json$/i }));

    await waitFor(() => {
      expect(mockJson).toHaveBeenCalledWith(365);
    });
  });

  it('shows an error toast when downloadHtml fails', async () => {
    const user = userEvent.setup();
    mockDownloadHtml.mockRejectedValueOnce(new Error('network error'));

    render(<CompliancePanel />);

    await user.click(screen.getByRole('button', { name: /^download html$/i }));

    await waitFor(() => {
      expect(mockPushToast).toHaveBeenCalledWith(
        expect.stringContaining('network error'),
        'error',
      );
    });
  });

  it('shows an error toast when complianceApi.json fails', async () => {
    const user = userEvent.setup();
    mockJson.mockRejectedValueOnce(new Error('server error'));

    render(<CompliancePanel />);

    await user.click(screen.getByRole('button', { name: /^view json$/i }));

    await waitFor(() => {
      expect(mockPushToast).toHaveBeenCalledWith(
        expect.stringContaining('server error'),
        'error',
      );
    });
  });
});
