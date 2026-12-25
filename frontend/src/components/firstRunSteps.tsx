// Steps of the first-run guide and how each one completes.
//
// One guided path for a new admin: add a switch, run the first scan, look at
// Devices and Topology, set a schedule, and (optional) add an alert channel.
// Every step completes from real data (bootstrapApi.getStatus), except
// "look at Devices and Topology", which completes when the user opens one of
// those pages after a scan (stored in the per-user guide preference).
//
// Steps the user's role cannot do keep a short "where to look" text instead
// (the viewer wording of the former Welcome dialog). They carry no done/next
// marker and do not count towards the progress.
//
// The step text must match the UI: Start Scan sits at the top of the
// Dashboard and Switches pages, Schedules is a tab of Settings, and Switches,
// Devices, Topology and Alerts are side-menu entries.

import React from 'react';
import type { BootstrapStatus, PermissionKey } from '../types';
import { WELCOME_GUIDE_LINKS, type GuideLink } from '../data/page-help';

export type FirstRunStepId = 'switch' | 'scan' | 'results' | 'schedule' | 'alerts';

/** What a step button does. */
export type FirstRunStepAction =
  | { kind: 'link'; label: string; page: string }
  | { kind: 'scan'; label: string }
  | { kind: 'starter-rules'; label: string };

export interface FirstRunStep {
  id: FirstRunStepId;
  title: string;
  body: React.ReactNode;
  guide: GuideLink;
  actions: FirstRunStepAction[];
  optional: boolean;
  /** False for a "where to look" step the user's role cannot do. */
  doable: boolean;
  /** Complete (only meaningful when doable). */
  done: boolean;
}

/** Real data the steps complete from. */
export interface FirstRunData {
  status: BootstrapStatus | null;
  /** The user opened Devices or Topology after a scan. */
  viewedResults: boolean;
}

export function buildFirstRunSteps(
  data: FirstRunData,
  can: (key: PermissionKey) => boolean,
): FirstRunStep[] {
  const s = data.status;
  const hasSwitch = Boolean(s?.has_switch);
  const hasScan = Boolean(s?.has_scan);

  const switchStep: FirstRunStep = can('switches:write')
    ? {
        id: 'switch',
        title: 'Add your first switch',
        body: (
          <>
            Open <strong>Switches</strong> and click <strong>Add Switch</strong>.
            Enter a name, the management IP address and the SSH login. Leave{' '}
            <strong>Device Type</strong> blank to detect the vendor
            automatically.
          </>
        ),
        guide: WELCOME_GUIDE_LINKS.addSwitch,
        actions: [{ kind: 'link', label: 'Go to Switches', page: 'switches' }],
        optional: false,
        doable: true,
        done: hasSwitch,
      }
    : {
        id: 'switch',
        title: 'Browse the switches',
        body: (
          <>
            Open <strong>Switches</strong> in the side menu to see the switches
            an administrator has added, with their status and last scan.
          </>
        ),
        guide: WELCOME_GUIDE_LINKS.addSwitch,
        actions: [{ kind: 'link', label: 'Go to Switches', page: 'switches' }],
        optional: false,
        doable: false,
        done: hasSwitch,
      };

  const scanStep: FirstRunStep = can('scan:trigger')
    ? {
        id: 'scan',
        title: 'Run the first scan',
        body: hasSwitch ? (
          <>
            Click <strong>Start Scan</strong> here or at the top of the{' '}
            <strong>Dashboard</strong>. The scan runs in the background, and a
            chip in the top bar shows its progress.
          </>
        ) : (
          <>
            A scan logs in to your switches and reads what they see. Add a
            switch first, then start the scan here or from the{' '}
            <strong>Dashboard</strong>.
          </>
        ),
        guide: WELCOME_GUIDE_LINKS.firstScan,
        actions: hasSwitch ? [{ kind: 'scan', label: 'Start Scan' }] : [],
        optional: false,
        doable: true,
        done: hasScan,
      }
    : {
        id: 'scan',
        title: 'Follow the scans',
        body: (
          <>
            Scans run in the background, on a schedule or when an administrator
            or operator starts one. The <strong>Dashboard</strong> shows when the
            last scan finished.
          </>
        ),
        guide: WELCOME_GUIDE_LINKS.scanSchedules,
        actions: [{ kind: 'link', label: 'Open the Dashboard', page: 'dashboard' }],
        optional: false,
        doable: false,
        done: hasScan,
      };

  const resultsStep: FirstRunStep = {
    id: 'results',
    title: 'Look at Devices and Topology',
    body: (
      <>
        <strong>Devices</strong> lists every MAC address the scan found, with
        its history. <strong>Topology</strong> draws your switches and their
        LLDP/CDP neighbors. Open one of them after the first scan.
      </>
    ),
    guide: WELCOME_GUIDE_LINKS.topology,
    actions: [
      { kind: 'link', label: 'Open Devices', page: 'devices' },
      { kind: 'link', label: 'Open Topology', page: 'topology' },
    ],
    optional: false,
    doable: true,
    done: hasScan && data.viewedResults,
  };

  const scheduleStep: FirstRunStep = can('schedules:manage')
    ? {
        id: 'schedule',
        title: 'Set a scan schedule',
        body: (
          <>
            Open <strong>Settings</strong>, then the <strong>Schedules</strong>{' '}
            tab, and add a schedule. NETMapper then scans on its own and keeps
            the inventory current.
          </>
        ),
        guide: WELCOME_GUIDE_LINKS.scanSchedules,
        actions: [{ kind: 'link', label: 'Open Schedules', page: 'schedules' }],
        optional: false,
        doable: true,
        done: Boolean(s?.has_scan_schedule),
      }
    : {
        id: 'schedule',
        title: 'Scans on a timer',
        body: (
          <>
            An administrator sets the scan schedules. The{' '}
            <strong>Schedules</strong> tab of <strong>Settings</strong> shows
            when the next scan runs.
          </>
        ),
        guide: WELCOME_GUIDE_LINKS.scanSchedules,
        actions: [{ kind: 'link', label: 'Open Schedules', page: 'schedules' }],
        optional: false,
        doable: false,
        done: Boolean(s?.has_scan_schedule),
      };

  const alertActions: FirstRunStepAction[] = [
    { kind: 'link', label: 'Open Alerting Settings', page: 'alerting-settings' },
  ];
  if (can('alert_rules:write')) {
    alertActions.push({ kind: 'starter-rules', label: 'Add starter alert rules' });
  }
  const alertStep: FirstRunStep = can('notifications:manage')
    ? {
        id: 'alerts',
        title: 'Add an alert channel',
        body: (
          <>
            Open <strong>Alerting Settings</strong> and add an email, Slack,
            Teams, webhook or Telegram channel. Alert rules then send their
            alerts to it.
          </>
        ),
        guide: WELCOME_GUIDE_LINKS.alertChannel,
        actions: alertActions,
        optional: true,
        doable: true,
        done: Boolean(s?.has_notification_channel),
      }
    : {
        id: 'alerts',
        title: 'Read the alerts',
        body: (
          <>
            The <strong>Alerts</strong> page lists what NETMapper noticed. An
            administrator chooses where alerts are sent.
          </>
        ),
        guide: WELCOME_GUIDE_LINKS.alertChannel,
        actions: [{ kind: 'link', label: 'Open Alerts', page: 'alerts' }],
        optional: true,
        doable: false,
        done: Boolean(s?.has_notification_channel),
      };

  return [switchStep, scanStep, resultsStep, scheduleStep, alertStep];
}

/** Progress over the steps the user can do. */
export interface FirstRunProgress {
  done: number;
  total: number;
  /** The first doable step that is not done, or null when all are done. */
  next: FirstRunStep | null;
  /** Every doable step that is not optional is done. */
  complete: boolean;
}

export function firstRunProgress(steps: FirstRunStep[]): FirstRunProgress {
  const doable = steps.filter((step) => step.doable);
  return {
    done: doable.filter((step) => step.done).length,
    total: doable.length,
    next: doable.find((step) => !step.done) ?? null,
    complete: doable.every((step) => step.done || step.optional),
  };
}
