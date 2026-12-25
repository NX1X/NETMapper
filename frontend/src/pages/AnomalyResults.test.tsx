// AnomalyResults.test.tsx - unit tests
//
// Tests cover:
//   1. Renders empty state when backend returns [] alerts
//   2. Renders alert cards when data contains anomaly alerts
//   3. Run-scan button fires POST /admin/anomaly/scan and shows result snackbar
//   4. Acknowledge button fires POST /alerts/{id}/acknowledge and hides the card
//   5. Error snackbar appears when the scan call fails
//   6. Error snackbar appears when acknowledge call fails

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import type { AppAlert } from '../types';

// ---- Mock the API module ----
vi.mock('../services/api', () => ({
  anomalyApi: {
    scan: vi.fn(),
    getAlerts: vi.fn(),
  },
  alertApi: {
    acknowledge: vi.fn(),
  },
}));

// ---- Mock usePolling ----
vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

import AnomalyResultsPage from './AnomalyResults';
import { anomalyApi, alertApi } from '../services/api';
import { usePolling } from '../hooks/usePolling';

const mockUsePolling = usePolling as ReturnType<typeof vi.fn>;
const mockAnomalyApi = anomalyApi as {
  scan: ReturnType<typeof vi.fn>;
  getAlerts: ReturnType<typeof vi.fn>;
};
const mockAlertApi = alertApi as unknown as {
  acknowledge: ReturnType<typeof vi.fn>;
};

const SAMPLE_ALERT: AppAlert = {
  id: 7,
  alert_rule_id: null,
  device_id: 3,
  alert_type: 'anomaly',
  severity: 'warning',
  title: 'Device count spike detected',
  message: 'Active device count jumped 35% in the last scan.',
  context: { previous_count: 80, current_count: 108, delta_pct: 35 },
  is_acknowledged: false,
  acknowledged_at: null,
  acknowledged_by: null,
  created_at: '2026-03-10T12:00:00Z',
};

function setupPolling(
  data: AppAlert[] | null,
  options: { loading?: boolean; error?: Error | null } = {}
) {
  mockUsePolling.mockReturnValue({
    data,
    loading: options.loading ?? false,
    error: options.error ?? null,
    refetch: vi.fn(),
  });
}

beforeEach(() => {
  vi.clearAllMocks();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('AnomalyResults page', () => {
  it('renders empty state when backend returns no alerts', () => {
    setupPolling([]);
    render(<AnomalyResultsPage />);
    expect(screen.getByTestId('empty-state')).toBeInTheDocument();
    expect(screen.getByText(/No anomalies detected yet/i)).toBeInTheDocument();
  });

  it('renders alert cards when alerts exist', () => {
    setupPolling([SAMPLE_ALERT]);
    render(<AnomalyResultsPage />);
    expect(screen.getByTestId(`alert-card-${SAMPLE_ALERT.id}`)).toBeInTheDocument();
    expect(screen.getByText(/Device count spike detected/i)).toBeInTheDocument();
  });

  it('run-scan button calls anomalyApi.scan and shows findings count in snackbar', async () => {
    mockAnomalyApi.scan.mockResolvedValue({ findings_count: 3, alerts_created: 2 });
    setupPolling([]);
    render(<AnomalyResultsPage />);

    const btn = screen.getByTestId('run-scan-btn');
    fireEvent.click(btn);

    await waitFor(() => {
      expect(mockAnomalyApi.scan).toHaveBeenCalledTimes(1);
    });
    await waitFor(() => {
      expect(screen.getByText(/3 finding/i)).toBeInTheDocument();
    });
  });

  it('acknowledge button calls alertApi.acknowledge and hides the card', async () => {
    mockAlertApi.acknowledge.mockResolvedValue({ message: 'acknowledged' });
    setupPolling([SAMPLE_ALERT]);
    render(<AnomalyResultsPage />);

    const btn = screen.getByTestId(`ack-btn-${SAMPLE_ALERT.id}`);
    fireEvent.click(btn);

    await waitFor(() => {
      expect(mockAlertApi.acknowledge).toHaveBeenCalledWith(SAMPLE_ALERT.id, 'admin');
    });
    await waitFor(() => {
      expect(screen.queryByTestId(`alert-card-${SAMPLE_ALERT.id}`)).not.toBeInTheDocument();
    });
  });

  it('shows error snackbar when the scan call fails', async () => {
    mockAnomalyApi.scan.mockRejectedValue(new Error('Scan error occurred'));
    setupPolling([]);
    render(<AnomalyResultsPage />);

    fireEvent.click(screen.getByTestId('run-scan-btn'));

    await waitFor(() => {
      expect(screen.getByText('Scan error occurred')).toBeInTheDocument();
    });
  });

  it('shows error snackbar when acknowledge call fails', async () => {
    mockAlertApi.acknowledge.mockRejectedValue(new Error('Ack failed'));
    setupPolling([SAMPLE_ALERT]);
    render(<AnomalyResultsPage />);

    fireEvent.click(screen.getByTestId(`ack-btn-${SAMPLE_ALERT.id}`));

    await waitFor(() => {
      expect(screen.getByText('Ack failed')).toBeInTheDocument();
    });
  });

  it('renders the detector-docs info box', () => {
    setupPolling([]);
    render(<AnomalyResultsPage />);
    expect(screen.getByTestId('detector-docs')).toBeInTheDocument();
    expect(screen.getByText('device_count_spike')).toBeInTheDocument();
    expect(screen.getByText('new_mac_oui_in_restricted_vlan')).toBeInTheDocument();
    expect(screen.getByText('consecutive_missed_scans')).toBeInTheDocument();
  });
});
