// Unit tests for PortTrafficPanel.
//
// Coverage:
//   1. Shows loading spinner on mount before the API call resolves
//   2. Shows "coming soon" panel when API returns 501 (ApiError)
//   3. Shows "coming soon" panel when API resolves 200 (future-proof)
//   4. Shows error alert on non-501 API errors
//   5. Error message is surfaced from the thrown error
//   6. Coming-soon panel contains text about port_samples

import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi, afterEach } from 'vitest';
import { PortTrafficPanel } from './PortTrafficPanel';

// ---------------------------------------------------------------------------
// Hoisted mocks
// ---------------------------------------------------------------------------

const { mockTraffic } = vi.hoisted(() => ({
  mockTraffic: vi.fn(),
}));

vi.mock('../services/api', () => ({
  switchPortHistoryApi: {
    traffic: mockTraffic,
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

afterEach(() => {
  vi.clearAllMocks();
});

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('<PortTrafficPanel />', () => {
  it('shows a loading spinner initially before the API call resolves', () => {
    // Return a promise that never resolves so we stay in loading state
    mockTraffic.mockReturnValue(new Promise(() => {}));
    render(<PortTrafficPanel switchId={1} />);
    expect(screen.getByTestId('port-traffic-loading')).toBeInTheDocument();
  });

  it('renders the coming-soon panel when the API throws a 501 ApiError', async () => {
    const { ApiError } = await import('../services/api');
    mockTraffic.mockRejectedValue(new ApiError('Not Implemented', 501, null));

    render(<PortTrafficPanel switchId={1} />);

    await waitFor(() => {
      expect(screen.getByTestId('port-traffic-coming-soon')).toBeInTheDocument();
    });
    expect(screen.getByText(/per-port traffic - coming soon/i)).toBeInTheDocument();
  });

  it('coming-soon panel mentions port_samples', async () => {
    const { ApiError } = await import('../services/api');
    mockTraffic.mockRejectedValue(new ApiError('Not Implemented', 501, null));

    render(<PortTrafficPanel switchId={5} />);

    await waitFor(() => {
      expect(screen.getByTestId('port-traffic-coming-soon')).toBeInTheDocument();
    });
    expect(screen.getByText(/port_samples/i)).toBeInTheDocument();
  });

  it('renders the coming-soon panel when the API unexpectedly resolves 200', async () => {
    mockTraffic.mockResolvedValue({ samples: [] });

    render(<PortTrafficPanel switchId={1} />);

    await waitFor(() => {
      expect(screen.getByTestId('port-traffic-coming-soon')).toBeInTheDocument();
    });
  });

  it('renders an error alert on non-501 API failures', async () => {
    const { ApiError } = await import('../services/api');
    mockTraffic.mockRejectedValue(new ApiError('Internal Server Error', 500, null));

    render(<PortTrafficPanel switchId={1} />);

    await waitFor(() => {
      expect(screen.getByTestId('port-traffic-error')).toBeInTheDocument();
    });
  });

  it('surfaces the error message from the thrown error', async () => {
    mockTraffic.mockRejectedValue(new Error('Connection refused'));

    render(<PortTrafficPanel switchId={1} />);

    await waitFor(() => {
      expect(screen.getByTestId('port-traffic-error')).toBeInTheDocument();
    });
    expect(screen.getByText(/connection refused/i)).toBeInTheDocument();
  });
});
