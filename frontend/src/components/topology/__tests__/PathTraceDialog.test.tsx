// Tests for PathTraceDialog component.
//
// ReactFlow is mocked so we can render the Dialog without canvas dependencies.
// Covers:
//   1. Dialog renders when open=true.
//   2. Trace button is disabled until both start and end are selected.
//   3. BFS path trace finds a direct link between two connected switches.
//   4. No-path case shows a warning message.

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { PathTraceDialog } from '../PathTraceDialog';
import type { Neighbor, Switch } from '../../../types';

// Minimal switch fixtures.
const SW_A: Switch = {
  id: 1,
  name: 'core-sw-a',
  ip_address: '10.0.0.1',
  username: 'admin',
  device_type: 'cisco_ios',
  port: 22,
  is_active: true,
  last_scan: null,
  auth_method: 'password',
  has_ssh_key: false,
};

const SW_B: Switch = {
  id: 2,
  name: 'edge-sw-b',
  ip_address: '10.0.0.2',
  username: 'admin',
  device_type: 'aruba_aoscx',
  port: 22,
  is_active: true,
  last_scan: null,
  auth_method: 'password',
  has_ssh_key: false,
};

const SW_C: Switch = {
  id: 3,
  name: 'leaf-sw-c',
  ip_address: '10.0.0.3',
  username: 'admin',
  device_type: 'cisco_ios',
  port: 22,
  is_active: true,
  last_scan: null,
  auth_method: 'password',
  has_ssh_key: false,
};

// Neighbor: A -> B on ge-0/0/1.
const N_A_B: Neighbor = {
  id: 1,
  switch_id: 1,
  local_port: 'ge-0/0/1',
  neighbor_device: 'edge-sw-b',
  neighbor_port: 'ge-0/0/0',
  neighbor_ip: '10.0.0.2',
  neighbor_platform: null,
  neighbor_capabilities: null,
  discovered_at: new Date().toISOString(),
  last_seen: new Date().toISOString(),
};

// Neighbor: B -> A (reverse)
const N_B_A: Neighbor = {
  id: 2,
  switch_id: 2,
  local_port: 'ge-0/0/0',
  neighbor_device: 'core-sw-a',
  neighbor_port: 'ge-0/0/1',
  neighbor_ip: '10.0.0.1',
  neighbor_platform: null,
  neighbor_capabilities: null,
  discovered_at: new Date().toISOString(),
  last_seen: new Date().toISOString(),
};

const noop = () => {};

describe('<PathTraceDialog />', () => {
  it('renders the dialog title when open', () => {
    render(
      <PathTraceDialog
        open={true}
        onClose={noop}
        switches={[SW_A, SW_B]}
        neighbors={[N_A_B]}
        onPathFound={noop}
      />
    );
    expect(screen.getByText(/trace l2 path/i)).toBeInTheDocument();
  });

  it('does not render dialog content when closed', () => {
    render(
      <PathTraceDialog
        open={false}
        onClose={noop}
        switches={[SW_A, SW_B]}
        neighbors={[N_A_B]}
        onPathFound={noop}
      />
    );
    expect(screen.queryByText(/trace l2 path/i)).not.toBeInTheDocument();
  });

  it('Trace button is disabled until both start and end switches are selected', () => {
    render(
      <PathTraceDialog
        open={true}
        onClose={noop}
        switches={[SW_A, SW_B]}
        neighbors={[N_A_B]}
        onPathFound={noop}
      />
    );
    const traceBtn = screen.getByRole('button', { name: /^trace$/i });
    expect(traceBtn).toBeDisabled();
  });

  it('calls onPathFound with a path when BFS finds a direct link', async () => {
    const onPathFound = vi.fn();
    const user = userEvent.setup();

    render(
      <PathTraceDialog
        open={true}
        onClose={noop}
        switches={[SW_A, SW_B, SW_C]}
        neighbors={[N_A_B, N_B_A]}
        onPathFound={onPathFound}
      />
    );

    // Select start switch via the autocomplete input.
    const startInput = screen.getByLabelText('start switch');
    await user.click(startInput);
    await user.type(startInput, 'core');

    await waitFor(() => {
      expect(screen.getByText(/core-sw-a/i)).toBeInTheDocument();
    });
    await user.click(screen.getByText(/core-sw-a/i));

    // Select end switch.
    const endInput = screen.getByLabelText('end switch');
    await user.click(endInput);
    await user.type(endInput, 'edge');

    await waitFor(() => {
      expect(screen.getByText(/edge-sw-b/i)).toBeInTheDocument();
    });
    await user.click(screen.getByText(/edge-sw-b/i));

    // Trace button should now be enabled.
    const traceBtn = screen.getByRole('button', { name: /trace$/i });
    expect(traceBtn).not.toBeDisabled();

    await user.click(traceBtn);

    await waitFor(() => {
      expect(onPathFound).toHaveBeenCalled();
      const [path] = onPathFound.mock.calls[0];
      expect(path).not.toBeNull();
      expect(path.length).toBeGreaterThanOrEqual(2);
    });
  });

  it('shows no-path warning when there is no route between the selected switches', async () => {
    const user = userEvent.setup();

    // SW_C is isolated (no neighbors linking to it).
    render(
      <PathTraceDialog
        open={true}
        onClose={noop}
        switches={[SW_A, SW_B, SW_C]}
        neighbors={[N_A_B]} // only A-B link; C is disconnected
        onPathFound={noop}
      />
    );

    const startInput = screen.getByLabelText('start switch');
    await user.click(startInput);
    await user.type(startInput, 'core');
    await waitFor(() => screen.getByText(/core-sw-a/i));
    await user.click(screen.getByText(/core-sw-a/i));

    const endInput = screen.getByLabelText('end switch');
    await user.click(endInput);
    await user.type(endInput, 'leaf');
    await waitFor(() => screen.getByText(/leaf-sw-c/i));
    await user.click(screen.getByText(/leaf-sw-c/i));

    await user.click(screen.getByRole('button', { name: /trace$/i }));

    await waitFor(() => {
      expect(screen.getByText(/no l2 path found/i)).toBeInTheDocument();
    });
  });

  it('Close button calls onClose', async () => {
    const onClose = vi.fn();
    const user = userEvent.setup();

    render(
      <PathTraceDialog
        open={true}
        onClose={onClose}
        switches={[SW_A, SW_B]}
        neighbors={[]}
        onPathFound={noop}
      />
    );

    await user.click(screen.getByRole('button', { name: /^close$/i }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
