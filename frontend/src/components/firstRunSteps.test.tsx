// Tests for the first-run guide steps: order, completion from real data,
// progress, and the viewer wording for steps a role cannot do.

import { describe, expect, it } from 'vitest';
import { buildFirstRunSteps, firstRunProgress } from './firstRunSteps';
import { hasPermission, type BootstrapStatus, type PermissionKey } from '../types';
import { VIEWER, OPERATOR } from '../test/permissions';

const NONE: BootstrapStatus = {
  has_switch: false,
  has_scan: false,
  has_notification_channel: false,
  has_scan_schedule: false,
};
const ALL: BootstrapStatus = {
  has_switch: true,
  has_scan: true,
  has_notification_channel: true,
  has_scan_schedule: true,
};

const canAll = () => true;
const canAs = (user: typeof VIEWER) => (key: PermissionKey) => hasPermission(user, key);

describe('buildFirstRunSteps', () => {
  it('lists the five steps in order', () => {
    const steps = buildFirstRunSteps({ status: NONE, viewedResults: false }, canAll);
    expect(steps.map((s) => s.id)).toEqual(['switch', 'scan', 'results', 'schedule', 'alerts']);
    expect(steps.find((s) => s.id === 'alerts')?.optional).toBe(true);
  });

  it('starts with nothing done and the switch step next', () => {
    const progress = firstRunProgress(
      buildFirstRunSteps({ status: NONE, viewedResults: false }, canAll)
    );
    expect(progress).toMatchObject({ done: 0, total: 5, complete: false });
    expect(progress.next?.id).toBe('switch');
  });

  it('completes steps from real data', () => {
    const steps = buildFirstRunSteps(
      { status: { ...NONE, has_switch: true, has_scan: true }, viewedResults: false },
      canAll
    );
    const progress = firstRunProgress(steps);
    expect(progress.done).toBe(2);
    expect(progress.next?.id).toBe('results');
  });

  it('completes the results step only after a scan and a visit', () => {
    const before = buildFirstRunSteps({ status: NONE, viewedResults: true }, canAll);
    expect(before.find((s) => s.id === 'results')?.done).toBe(false);
    const after = buildFirstRunSteps(
      { status: { ...NONE, has_scan: true }, viewedResults: true },
      canAll
    );
    expect(after.find((s) => s.id === 'results')?.done).toBe(true);
  });

  it('is complete when every required step is done, even without a channel', () => {
    const progress = firstRunProgress(
      buildFirstRunSteps(
        { status: { ...ALL, has_notification_channel: false }, viewedResults: true },
        canAll
      )
    );
    expect(progress.complete).toBe(true);
    expect(progress.next?.id).toBe('alerts');
  });

  it('offers Start Scan only once a switch exists', () => {
    const noSwitch = buildFirstRunSteps({ status: NONE, viewedResults: false }, canAll);
    expect(noSwitch.find((s) => s.id === 'scan')?.actions).toEqual([]);
    const withSwitch = buildFirstRunSteps(
      { status: { ...NONE, has_switch: true }, viewedResults: false },
      canAll
    );
    expect(withSwitch.find((s) => s.id === 'scan')?.actions).toEqual([
      { kind: 'scan', label: 'Start Scan' },
    ]);
  });

  it('links each step to its real page', () => {
    const steps = buildFirstRunSteps({ status: NONE, viewedResults: false }, canAll);
    const pages = steps.flatMap((s) =>
      s.actions.flatMap((a) => (a.kind === 'link' ? [a.page] : []))
    );
    expect(pages).toEqual(['switches', 'devices', 'topology', 'schedules', 'alerting-settings']);
  });

  it('gives a viewer the browse wording and counts only the results step', () => {
    const steps = buildFirstRunSteps({ status: NONE, viewedResults: false }, canAs(VIEWER));
    expect(steps.map((s) => s.title)).toEqual([
      'Browse the switches',
      'Follow the scans',
      'Look at Devices and Topology',
      'Scans on a timer',
      'Read the alerts',
    ]);
    expect(steps.filter((s) => s.doable).map((s) => s.id)).toEqual(['results']);
    expect(steps.some((s) => s.actions.some((a) => a.kind !== 'link'))).toBe(false);
    expect(firstRunProgress(steps).total).toBe(1);
  });

  it('gives an operator the switch and scan steps but not the admin ones', () => {
    const steps = buildFirstRunSteps({ status: NONE, viewedResults: false }, canAs(OPERATOR));
    expect(steps.filter((s) => s.doable).map((s) => s.id)).toEqual(['switch', 'scan', 'results']);
  });
});
