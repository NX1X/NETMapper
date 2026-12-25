// AlertWhyDetails: links follow the user's permissions; a rule test shows
// its rule; an anomaly detector shows threshold and observed value.

import { render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { AlertWhyDetails } from './AlertWhyPanel';
import { asUser, VIEWER } from '../test/permissions';
import type { AppAlert } from '../types';

const alert = (why: AppAlert['why']): AppAlert => ({
  id: 9,
  alert_rule_id: 3,
  device_id: null,
  alert_type: 'device_count_spike',
  severity: 'warning',
  title: 'Anomaly: device_count_spike',
  message: 'm',
  context: null,
  is_acknowledged: false,
  acknowledged_at: null,
  acknowledged_by: null,
  created_at: '2026-12-21T07:00:00Z',
  why,
});

const spike: AppAlert['why'] = {
  version: 1,
  summary: '5 new devices in the last 24 hours, 50% growth over 10 known devices; the limit is 20%.',
  source: 'anomaly_detector',
  rule: { id: null, name: 'device_count_spike' },
  condition: 'New devices grew faster than the allowed percentage',
  threshold: 20,
  observed: 50,
  unit: '%',
  window: 'last 24 hours',
  target: { type: 'network', id: null, name: 'all devices', port: null },
  started_at: '2026-12-21T07:00:00Z',
  model: null,
};

describe('<AlertWhyDetails />', () => {
  it('shows threshold and observed value with the unit', () => {
    render(<AlertWhyDetails alert={alert(spike)} />);
    const details = screen.getByTestId('why-details');
    expect(details).toHaveTextContent('Threshold20%');
    expect(details).toHaveTextContent('Observed50%');
    expect(details).toHaveTextContent('Anomaly detector');
    expect(within(details).getAllByRole('link', { name: /show all devices/i })[0]).toHaveAttribute(
      'href',
      '#/devices'
    );
    // A detector is not an alert rule: its name has no link.
    expect(within(details).queryByRole('link', { name: 'device_count_spike' })).toBeNull();
  });

  it('links a real rule to the alert rules', () => {
    render(
      <AlertWhyDetails
        alert={alert({
          ...spike!,
          summary: 'A user sent a test alert for rule Core down. No condition was checked.',
          source: 'rule_test',
          rule: { id: 3, name: 'Core down' },
          target: null,
        })}
      />
    );
    const details = screen.getByTestId('why-details');
    expect(within(details).getByRole('link', { name: 'Core down' })).toHaveAttribute(
      'href',
      '#/alerting-settings'
    );
    expect(within(details).getByRole('link', { name: 'Open alert rules' })).toBeInTheDocument();
    expect(details).toHaveTextContent('Rule test');
  });

  it('shows names without links when the user may not open them', () => {
    const noReads = { ...VIEWER, permissions: ['alerts:read'] };
    render(<AlertWhyDetails alert={alert(spike)} />, { wrapper: asUser(noReads) });
    const details = screen.getByTestId('why-details');
    expect(within(details).queryAllByRole('link')).toHaveLength(0);
    expect(details).toHaveTextContent('device_count_spike');
    expect(details).toHaveTextContent('network all devices');
  });

  it('shows the empty message for an alert without details', () => {
    render(<AlertWhyDetails alert={alert(null)} />);
    expect(screen.getByText('No details recorded for this alert.')).toBeInTheDocument();
  });

  it('treats a missing why field (older backend) as no details', () => {
    const old = alert(null);
    delete old.why;
    render(<AlertWhyDetails alert={old} />);
    expect(screen.getByTestId('why-empty')).toBeInTheDocument();
  });
});
