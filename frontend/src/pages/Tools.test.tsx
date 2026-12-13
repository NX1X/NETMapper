// Tools page tests
// The component uses the async tool-run flow (useToolRun hook)
// which calls toolsApi.kickoffRun + toolsApi.getRun instead of the
// synchronous toolsApi.dns/ping/etc. methods. Tests mock kickoffRun and
// getRun to simulate the full async flow.
//
// What this covers:
//   - Page renders with all 5 tabs (DNS, Ping, Traceroute, Port Scan, MTU)
//   - Each section's Run button submits the right API call via kickoffRun
//   - Results render correctly in tables/summaries after getRun returns done
//   - Errors surface in Alert components when getRun returns error status
//   - Client-side input validation fires before the API call

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Tools } from './Tools';
import type { ToolRun, ToolRunKickoff } from '../types';

const { mockKickoffRun, mockGetRun, mockListRuns } = vi.hoisted(() => ({
  mockKickoffRun: vi.fn(),
  mockGetRun: vi.fn(),
  mockListRuns: vi.fn(),
}));

vi.mock('../services/api', () => ({
  toolsApi: {
    // Sync shortcuts still exported (used by scripts); not used by the page.
    dns: vi.fn(),
    ping: vi.fn(),
    traceroute: vi.fn(),
    portScan: vi.fn(),
    mtu: vi.fn(),
    // Async flow - used by useToolRun and ToolRunsPanel.
    kickoffRun: mockKickoffRun,
    getRun: mockGetRun,
    listRuns: mockListRuns,
  },
}));

afterEach(() => {
  vi.clearAllMocks();
});

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

const NOW = '2026-05-28T00:00:00Z';

function makeKickoff(task_id = 1): ToolRunKickoff {
  return { task_id, started_at: NOW, status: 'running' };
}

function makeDoneRun(task_id: number, result: unknown, kind: ToolRun['tool_kind'] = 'dns'): ToolRun {
  return {
    id: task_id,
    user_id: 1,
    tool_kind: kind,
    params: {},
    started_at: NOW,
    completed_at: NOW,
    status: 'done',
    result,
    error_message: null,
  };
}

function makeErrorRun(task_id: number, error_message: string, kind: ToolRun['tool_kind'] = 'dns'): ToolRun {
  return {
    id: task_id,
    user_id: 1,
    tool_kind: kind,
    params: {},
    started_at: NOW,
    completed_at: NOW,
    status: 'error',
    result: null,
    error_message,
  };
}

// Setup mock: kickoffRun returns kickoff; getRun always returns a done run.
// Using mockResolvedValue (persistent) rather than Once so the setInterval
// poll loop inside useToolRun never gets undefined on repeat calls.
function setupRun(result: unknown, task_id = 1, kind: ToolRun['tool_kind'] = 'dns') {
  mockKickoffRun.mockResolvedValueOnce(makeKickoff(task_id));
  mockGetRun.mockResolvedValue(makeDoneRun(task_id, result, kind));
  // ToolRunsPanel also calls listRuns on a 5s poll - return empty to avoid noise.
  mockListRuns.mockResolvedValue([]);
}

function setupErrorRun(errorMsg: string, task_id = 1, kind: ToolRun['tool_kind'] = 'dns') {
  mockKickoffRun.mockResolvedValueOnce(makeKickoff(task_id));
  mockGetRun.mockResolvedValue(makeErrorRun(task_id, errorMsg, kind));
  mockListRuns.mockResolvedValue([]);
}

// ---------------------------------------------------------------------------
// Result fixture data (same shapes as the backend response types)
// ---------------------------------------------------------------------------

const DNS_RESULT = [
  { resolver: '1.1.1.1', ip: '93.184.216.34', latency_ms: 12.5, error: null },
  { resolver: '8.8.8.8', ip: '93.184.216.34', latency_ms: 18.2, error: null },
];

const PING_RESULT = {
  target: '8.8.8.8',
  sent: 4,
  received: 4,
  avg_ms: 12.1,
  min_ms: 10.0,
  max_ms: 14.5,
  loss_percent: 0,
};

const TRACEROUTE_RESULT = [
  { hop: 1, ip: '192.168.1.1', latency_ms: 1.2 },
  { hop: 2, ip: '10.0.0.1', latency_ms: 5.4 },
];

const PORT_SCAN_RESULT = [
  { port: 22, status: 'open', latency_ms: 2.1 },
  { port: 80, status: 'closed', latency_ms: null },
  { port: 443, status: 'open', latency_ms: 2.3 },
];

const MTU_RESULT = { path_mtu: 1500, fragments: false };

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('<Tools /> - page structure', () => {
  it('renders the page heading', () => {
    mockListRuns.mockResolvedValue([]);
    render(<Tools />);
    expect(screen.getByRole('heading', { name: /network tools/i, level: 1 })).toBeInTheDocument();
  });

  it('renders all 5 tabs', () => {
    mockListRuns.mockResolvedValue([]);
    render(<Tools />);
    expect(screen.getByRole('tab', { name: /dns/i })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /ping/i })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /traceroute/i })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /port scan/i })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /mtu/i })).toBeInTheDocument();
  });

  it('DNS tab is active by default', () => {
    mockListRuns.mockResolvedValue([]);
    render(<Tools />);
    expect(screen.getByText('DNS Lookup')).toBeInTheDocument();
  });
});

describe('<Tools /> - DNS tab', () => {
  it('Run button calls toolsApi.kickoffRun with dns kind and hostname', async () => {
    setupRun(DNS_RESULT);
    const user = userEvent.setup();
    render(<Tools />);

    const hostnameInput = screen.getByLabelText(/hostname/i);
    await user.type(hostnameInput, 'example.com');
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    await waitFor(() => {
      expect(mockKickoffRun).toHaveBeenCalledWith(
        'dns',
        expect.objectContaining({ name: 'example.com' }),
      );
    });
  });

  it('DNS results render in a table after run completes', async () => {
    setupRun(DNS_RESULT);
    const user = userEvent.setup();
    render(<Tools />);

    await user.type(screen.getByLabelText(/hostname/i), 'example.com');
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    await waitFor(() => {
      expect(screen.getByText('1.1.1.1')).toBeInTheDocument();
      expect(screen.getAllByText('93.184.216.34').length).toBeGreaterThan(0);
    });
  });

  it('DNS error surfaces in Alert when run status is error', async () => {
    setupErrorRun('DNS server unreachable');
    const user = userEvent.setup();
    render(<Tools />);

    await user.type(screen.getByLabelText(/hostname/i), 'example.com');
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    await waitFor(() => {
      expect(screen.getByText(/dns server unreachable/i)).toBeInTheDocument();
    });
  });

  it('empty hostname shows validation error without calling API', async () => {
    mockListRuns.mockResolvedValue([]);
    const user = userEvent.setup();
    render(<Tools />);
    await user.click(screen.getByRole('button', { name: /^run$/i }));
    expect(mockKickoffRun).not.toHaveBeenCalled();
    expect(screen.getByText(/target is required/i)).toBeInTheDocument();
  });
});

describe('<Tools /> - Ping tab', () => {
  it('Run button calls toolsApi.kickoffRun with ping kind and target', async () => {
    setupRun(PING_RESULT, 2);
    const user = userEvent.setup();
    render(<Tools />);

    await user.click(screen.getByRole('tab', { name: /ping/i }));

    const targetInput = await screen.findByLabelText(/target/i);
    await user.type(targetInput, '8.8.8.8');
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    await waitFor(() => {
      expect(mockKickoffRun).toHaveBeenCalledWith(
        'ping',
        expect.objectContaining({ target: '8.8.8.8' }),
      );
    });
  });

  it('Ping results render packet stats', async () => {
    setupRun(PING_RESULT, 2);
    const user = userEvent.setup();
    render(<Tools />);

    await user.click(screen.getByRole('tab', { name: /ping/i }));
    const targetInput = await screen.findByLabelText(/target/i);
    await user.type(targetInput, '8.8.8.8');
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    await waitFor(() => {
      expect(screen.getByText('0.0%')).toBeInTheDocument();
    });
  });

  it('Ping error surfaces in Alert', async () => {
    setupErrorRun('Host unreachable', 2);
    const user = userEvent.setup();
    render(<Tools />);

    await user.click(screen.getByRole('tab', { name: /ping/i }));
    const targetInput = await screen.findByLabelText(/target/i);
    await user.type(targetInput, '8.8.8.8');
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    await waitFor(() => {
      expect(screen.getByText(/host unreachable/i)).toBeInTheDocument();
    });
  });
});

describe('<Tools /> - Traceroute tab', () => {
  it('Run button calls toolsApi.kickoffRun with traceroute kind', async () => {
    setupRun(TRACEROUTE_RESULT, 3);
    const user = userEvent.setup();
    render(<Tools />);

    await user.click(screen.getByRole('tab', { name: /traceroute/i }));
    const targetInput = await screen.findByLabelText(/target/i);
    await user.type(targetInput, '8.8.8.8');
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    await waitFor(() => {
      expect(mockKickoffRun).toHaveBeenCalledWith(
        'traceroute',
        expect.objectContaining({ target: '8.8.8.8' }),
      );
    });
  });

  it('Traceroute results render in a table', async () => {
    setupRun(TRACEROUTE_RESULT, 3);
    const user = userEvent.setup();
    render(<Tools />);

    await user.click(screen.getByRole('tab', { name: /traceroute/i }));
    const targetInput = await screen.findByLabelText(/target/i);
    await user.type(targetInput, '8.8.8.8');
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    await waitFor(() => {
      expect(screen.getByText('192.168.1.1')).toBeInTheDocument();
      expect(screen.getByText('10.0.0.1')).toBeInTheDocument();
    });
  });

  it('Traceroute error surfaces in Alert', async () => {
    setupErrorRun('Traceroute timeout', 3);
    const user = userEvent.setup();
    render(<Tools />);

    await user.click(screen.getByRole('tab', { name: /traceroute/i }));
    const targetInput = await screen.findByLabelText(/target/i);
    await user.type(targetInput, '8.8.8.8');
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    await waitFor(() => {
      expect(screen.getByText(/traceroute timeout/i)).toBeInTheDocument();
    });
  });
});

describe('<Tools /> - Port Scan tab', () => {
  it('Run button calls toolsApi.kickoffRun with port_scan kind', async () => {
    setupRun(PORT_SCAN_RESULT, 4);
    const user = userEvent.setup();
    render(<Tools />);

    await user.click(screen.getByRole('tab', { name: /port scan/i }));
    const targetInput = await screen.findByLabelText(/target/i);
    await user.type(targetInput, '192.168.1.1');
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    await waitFor(() => {
      expect(mockKickoffRun).toHaveBeenCalledWith(
        'port_scan',
        expect.objectContaining({ target: '192.168.1.1', ports: '22,80,443' }),
      );
    });
  });

  it('Port scan results render in a table', async () => {
    setupRun(PORT_SCAN_RESULT, 4);
    const user = userEvent.setup();
    render(<Tools />);

    await user.click(screen.getByRole('tab', { name: /port scan/i }));
    const targetInput = await screen.findByLabelText(/target/i);
    await user.type(targetInput, '192.168.1.1');
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    await waitFor(() => {
      expect(screen.getByText('22')).toBeInTheDocument();
      expect(screen.getAllByText('open').length).toBeGreaterThan(0);
    });
  });

  it('invalid port spec shows validation error without calling API', async () => {
    mockListRuns.mockResolvedValue([]);
    const user = userEvent.setup();
    render(<Tools />);

    await user.click(screen.getByRole('tab', { name: /port scan/i }));
    const targetInput = await screen.findByLabelText(/target/i);
    await user.type(targetInput, '192.168.1.1');

    // Clear default ports and type invalid value
    const portsInput = screen.getByLabelText(/ports/i);
    await user.clear(portsInput);
    await user.type(portsInput, '99999');
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    expect(mockKickoffRun).not.toHaveBeenCalled();
    expect(screen.getByText(/invalid port/i)).toBeInTheDocument();
  });

  it('Port scan error surfaces in Alert', async () => {
    setupErrorRun('Connection refused', 4);
    const user = userEvent.setup();
    render(<Tools />);

    await user.click(screen.getByRole('tab', { name: /port scan/i }));
    const targetInput = await screen.findByLabelText(/target/i);
    await user.type(targetInput, '192.168.1.1');
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    await waitFor(() => {
      expect(screen.getByText(/connection refused/i)).toBeInTheDocument();
    });
  });
});

describe('<Tools /> - MTU tab', () => {
  it('Run button calls toolsApi.kickoffRun with mtu kind and target', async () => {
    setupRun(MTU_RESULT, 5);
    const user = userEvent.setup();
    render(<Tools />);

    await user.click(screen.getByRole('tab', { name: /mtu/i }));
    const targetInput = await screen.findByLabelText(/target/i);
    await user.type(targetInput, '8.8.8.8');
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    await waitFor(() => {
      expect(mockKickoffRun).toHaveBeenCalledWith(
        'mtu',
        expect.objectContaining({ target: '8.8.8.8' }),
      );
    });
  });

  it('MTU result renders path_mtu value', async () => {
    setupRun(MTU_RESULT, 5);
    const user = userEvent.setup();
    render(<Tools />);

    await user.click(screen.getByRole('tab', { name: /mtu/i }));
    const targetInput = await screen.findByLabelText(/target/i);
    await user.type(targetInput, '8.8.8.8');
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    await waitFor(() => {
      expect(screen.getByText(/1500 bytes/i)).toBeInTheDocument();
    });
  });

  it('MTU error surfaces in Alert', async () => {
    setupErrorRun('Permission denied: raw socket', 5);
    const user = userEvent.setup();
    render(<Tools />);

    await user.click(screen.getByRole('tab', { name: /mtu/i }));
    const targetInput = await screen.findByLabelText(/target/i);
    await user.type(targetInput, '8.8.8.8');
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    await waitFor(() => {
      expect(screen.getByText(/permission denied/i)).toBeInTheDocument();
    });
  });
});

describe('<Tools /> - client-side port validation', () => {
  it('port range > 100 ports is rejected', async () => {
    mockListRuns.mockResolvedValue([]);
    const user = userEvent.setup();
    render(<Tools />);

    await user.click(screen.getByRole('tab', { name: /port scan/i }));
    const targetInput = await screen.findByLabelText(/target/i);
    await user.type(targetInput, '192.168.1.1');
    const portsInput = screen.getByLabelText(/ports/i);
    await user.clear(portsInput);
    await user.type(portsInput, '1-200');
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    expect(mockKickoffRun).not.toHaveBeenCalled();
    expect(screen.getByText(/at most 100 ports/i)).toBeInTheDocument();
  });

  it('valid comma-separated ports pass validation', async () => {
    setupRun([], 4);
    const user = userEvent.setup();
    render(<Tools />);

    await user.click(screen.getByRole('tab', { name: /port scan/i }));
    const targetInput = await screen.findByLabelText(/target/i);
    await user.type(targetInput, '192.168.1.1');
    // Default ports 22,80,443 are already valid
    await user.click(screen.getByRole('button', { name: /^run$/i }));

    await waitFor(() => {
      expect(mockKickoffRun).toHaveBeenCalled();
    });
  });
});

// Verify tab switching
describe('<Tools /> - tab switching', () => {
  it('switching tabs shows the correct tool section', async () => {
    mockListRuns.mockResolvedValue([]);
    const user = userEvent.setup();
    render(<Tools />);

    // Default: DNS
    expect(screen.getByText('DNS Lookup')).toBeInTheDocument();

    // Switch to Ping - heading is "Ping" (h6) distinct from tab button
    await user.click(screen.getByRole('tab', { name: /ping/i }));
    await waitFor(() => {
      // Use heading role to disambiguate from the tab label
      expect(screen.getByRole('heading', { name: /^ping$/i })).toBeInTheDocument();
    });

    // Switch to MTU
    await user.click(screen.getByRole('tab', { name: /mtu/i }));
    await waitFor(() => {
      expect(screen.getByText('MTU Probe')).toBeInTheDocument();
    });
  });
});
