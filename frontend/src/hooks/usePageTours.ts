// usePageTours - registry of per-page walkthrough step definitions.
//
// TourStep.targetSelector is a CSS selector for the element to highlight.
// It should match a stable data-testid, id, or role+name on the page.
// Steps are skipped gracefully when the target is not found in the DOM.
//
// localStorage key pattern: netmapper.tour_seen.<pageKey>

import type { PermissionKey } from '../types';

export interface TourStep {
  /** CSS selector for the element to highlight. */
  targetSelector: string;
  /** Short heading shown in the floating card. */
  title: string;
  /** Body copy explaining what this element does. */
  body: string;
  /** Which side of the target the floating card should prefer. */
  placement: 'top' | 'bottom' | 'left' | 'right';
  /** Permission the step's control needs; the step is dropped without it. */
  requires?: PermissionKey;
}

const TOUR_SEEN_PREFIX = 'netmapper.tour_seen.';

// ---------------------------------------------------------------------------
// Per-page tour definitions
// ---------------------------------------------------------------------------

const TOURS: Record<string, TourStep[]> = {
  dashboard: [
    {
      targetSelector: '[data-tour="dashboard-stat-cards"]',
      title: 'Device counts',
      body: 'These cards show your total, active, and inactive device counts plus how many switches are configured. They refresh every 10 seconds.',
      placement: 'bottom',
    },
    {
      targetSelector: '[data-tour="dashboard-start-scan"]',
      title: 'Start a scan',
      body: 'Click "Start Scan" to immediately run a discovery scan against all active switches. The AppBar progress chip updates in real time.',
      placement: 'bottom',
      requires: 'scan:trigger',
    },
    {
      targetSelector: '[data-tour="dashboard-customize"]',
      title: 'Customize widgets',
      body: 'Open the Customize drawer to toggle individual widgets on or off. Your preference is saved per-user on the server.',
      placement: 'bottom',
    },
    {
      targetSelector: '[data-tour="dashboard-vendor-chart"]',
      title: 'Vendor chart',
      body: 'This bar chart breaks down your device inventory by manufacturer OUI. Hover a bar to see the exact count.',
      placement: 'top',
    },
    {
      targetSelector: '[data-tour="dashboard-last-scan"]',
      title: 'Last scan time',
      body: 'Shows when the most recent scan completed. If this is very old you may want to check your scan schedules.',
      placement: 'top',
    },
  ],
  devices: [
    {
      targetSelector: '[data-tour="devices-search"]',
      title: 'Search devices',
      body: 'Type any part of a MAC address, IP, vendor name, hostname, port, or VLAN to filter the table instantly.',
      placement: 'bottom',
    },
    {
      targetSelector: '[data-tour="devices-tag-filter"]',
      title: 'Tag filter',
      body: 'Press Enter after typing a tag name to add it as a filter. Only devices that have ALL the selected tags will show.',
      placement: 'bottom',
    },
    {
      targetSelector: '[data-tour="devices-export"]',
      title: 'Export CSV',
      body: 'Download every device in the current filtered view as a CSV file. Useful for audits and offline analysis.',
      placement: 'bottom',
    },
    {
      targetSelector: '[data-tour="devices-reclassify"]',
      title: 'Re-classify',
      body: 'Re-run the vendor and OS classifier across all devices. Useful after adding new OUI data or custom rules.',
      placement: 'bottom',
      requires: 'devices:write',
    },
    {
      targetSelector: '[data-tour="devices-grid"]',
      title: 'Device grid',
      body: 'Click the History icon on any row to see a timeline of state changes for that device. Use the checkbox column to select rows for bulk actions.',
      placement: 'top',
    },
  ],
  switches: [
    {
      targetSelector: '[data-tour="switches-add"]',
      title: 'Add a switch',
      body: 'Click "Add Switch" to open the form. Enter the name, IP address, SSH credentials, and device type. NETMapper will auto-detect the vendor on the first scan.',
      placement: 'bottom',
      requires: 'switches:write',
    },
    {
      targetSelector: '[data-tour="switches-import"]',
      title: 'Bulk import',
      body: 'Import switches from a CSV, JSON, or YAML file. Use the "Dry-run preview" step to validate before committing.',
      placement: 'bottom',
      requires: 'switches:write',
    },
    {
      targetSelector: '[data-tour="switches-scan"]',
      title: 'Start a scan',
      body: 'Trigger an immediate scan of all active switches. Progress is shown in the AppBar chip at the top of the page.',
      placement: 'bottom',
      requires: 'scan:trigger',
    },
    {
      targetSelector: '[data-tour="switches-grid"]',
      title: 'Switch grid',
      body: 'Each row shows the switch status, last scan time, and device count. Use the pencil icon to edit credentials or the trash icon to remove a switch.',
      placement: 'top',
    },
  ],
  topology: [
    {
      targetSelector: '[data-tour="topology-search"]',
      title: 'Search and filter',
      body: 'Type a switch name or pick VLANs to highlight matching nodes and dim everything else.',
      placement: 'bottom',
    },
    {
      targetSelector: '[data-tour="topology-heatmap"]',
      title: 'Heatmap overlays',
      body: 'Choose Utilisation, Errors, Last-seen, or VLAN to colour-code the edges. Green is healthy; red needs attention.',
      placement: 'bottom',
    },
    {
      targetSelector: '[data-tour="topology-export"]',
      title: 'Export',
      body: 'Download the topology as an SVG image or copy a Mermaid diagram to your clipboard for documentation.',
      placement: 'bottom',
    },
    {
      targetSelector: '[data-tour="topology-graph"]',
      title: 'The graph',
      body: 'Click a switch node to see its details. Drag nodes to rearrange the layout. Use the mini-map toggle to navigate large topologies.',
      placement: 'right',
    },
    {
      targetSelector: '[data-tour="topology-path-trace"]',
      title: 'L2 path trace',
      body: 'Pick a source and destination switch to highlight the shortest L2 path between them. Useful for troubleshooting.',
      placement: 'bottom',
    },
  ],
  'ai-chat': [
    {
      targetSelector: '[data-tour="ai-chat-new"]',
      title: 'Start a conversation',
      body: 'Click "New conversation" and pick an AI provider (OpenAI, Anthropic, Gemini). Configure API keys first in Settings - AI.',
      placement: 'bottom',
    },
    {
      targetSelector: '[data-tour="ai-chat-input"]',
      title: 'Ask a question',
      body: 'Type any question about your network. The AI can look up device counts, alert status, VLANs, switch health, and more. Press Enter to send.',
      placement: 'top',
    },
    {
      targetSelector: '[data-tour="ai-chat-rail"]',
      title: 'Conversation history',
      body: 'Past conversations are saved here. Click to reopen one. Delete a conversation with the trash icon.',
      placement: 'right',
    },
    {
      targetSelector: '[data-tour="ai-chat-copy"]',
      title: 'Copy a response',
      body: 'Hover over any AI message and click the copy icon to copy the raw text to your clipboard.',
      placement: 'left',
    },
  ],
  schedules: [
    {
      targetSelector: '[data-tour="schedules-add"]',
      title: 'Create a schedule',
      body: 'Click "Add Schedule" to open the form. Enter a cron expression and choose whether the schedule is enabled.',
      placement: 'bottom',
      requires: 'schedules:manage',
    },
    {
      targetSelector: '[data-tour="schedules-toggle"]',
      title: 'Enable / disable',
      body: 'Toggle the active switch on any row to pause a schedule without deleting it.',
      placement: 'left',
      requires: 'schedules:manage',
    },
    {
      targetSelector: '[data-tour="schedules-next-run"]',
      title: 'Next run time',
      body: 'The "Next run" column shows when this schedule is next due to fire. If the column is empty the cron expression may be invalid.',
      placement: 'top',
    },
    {
      targetSelector: '[data-tour="schedules-delete"]',
      title: 'Delete a schedule',
      body: 'Click the trash icon to permanently remove a schedule. This does not affect scans that have already run.',
      placement: 'left',
      requires: 'schedules:manage',
    },
  ],
};

// ---------------------------------------------------------------------------
// Exported helpers
// ---------------------------------------------------------------------------

/**
 * Returns the tour steps for the given page key, or null if none are defined.
 * With `can`, steps whose control needs a permission the user lacks are left
 * out, so a tour never points at a hidden button.
 */
export function getTourForPage(
  page: string,
  can?: (key: PermissionKey) => boolean,
): TourStep[] | null {
  const steps = TOURS[page];
  if (!steps) return null;
  if (!can) return steps;
  return steps.filter((s) => !s.requires || can(s.requires));
}

/** Marks a tour as seen in localStorage so it does not auto-play again. */
export function markTourSeen(page: string): void {
  try {
    localStorage.setItem(`${TOUR_SEEN_PREFIX}${page}`, '1');
  } catch {
    // localStorage may be unavailable in some environments - fail silently.
  }
}

/** Returns true if the tour for this page has been marked seen. */
export function isTourSeen(page: string): boolean {
  try {
    return localStorage.getItem(`${TOUR_SEEN_PREFIX}${page}`) === '1';
  } catch {
    return false;
  }
}

/** Resets the tour-seen flag for a page so it will play again on next visit. */
export function resetTourSeen(page: string): void {
  try {
    localStorage.removeItem(`${TOUR_SEEN_PREFIX}${page}`);
  } catch {
    // Fail silently.
  }
}

/** Returns all page keys that have tours defined. */
export function getTourPageKeys(): string[] {
  return Object.keys(TOURS);
}
