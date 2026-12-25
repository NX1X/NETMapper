// Per-page help content for the ContextHelpDrawer.
// Add a new entry here whenever a new page is added to the app.

import { REPO_DOCS_URL, WEBSITE_URL } from '../branding';

export interface PageHelp {
  /** Display title used as the drawer heading. */
  title: string;
  /** One-paragraph description of what the page does. */
  description: string;
  /** 3-5 bullet points covering the most common tasks a user performs here. */
  commonTasks: string[];
  /** The slug used to build the docs URL: https://netmapper.nx1xlab.dev/docs/<slug> */
  docsSlug: string;
  /** Optional extra topics, each a short paragraph with an optional docs link. */
  sections?: PageHelpSection[];
}

export interface PageHelpSection {
  title: string;
  body: string;
  /** Full URL of a docs page about this topic. */
  linkUrl?: string;
  linkLabel?: string;
}

/** The SSH host keys guide in the public repository. */
export const SSH_HOST_KEYS_DOCS_URL = `${REPO_DOCS_URL}/admin/ssh-host-keys.md`;

/** Guide pages on the website. Only these pages exist today. */
export const WEBSITE_DOCS_URL = `${WEBSITE_URL}/docs`;
export const WEBSITE_GUIDE_PAGES = ['install', 'configuration', 'operations', 'security'] as const;
export type WebsiteGuidePage = (typeof WEBSITE_GUIDE_PAGES)[number];

/** URL of one guide page on the website. */
export function websiteGuideUrl(page: WebsiteGuidePage): string {
  return `${WEBSITE_DOCS_URL}/${page}`;
}

/** URL of a guide in the docs/ folder of the public repository. */
export function repoGuideUrl(pathInDocs: string): string {
  return `${REPO_DOCS_URL}/${pathInDocs}`;
}

/** A link to a guide: visible text and full URL. */
export interface GuideLink {
  label: string;
  url: string;
}

/**
 * Guides linked from the first-admin setup step and the first-run guide.
 * Each URL must point at a website page in WEBSITE_GUIDE_PAGES, or at a
 * file (and heading) under docs/. guide-links.test.ts checks this.
 */
export const WELCOME_GUIDE_LINKS = {
  /** How to read the setup code (Docker Compose install guide, step 5). */
  setupCode: {
    label: 'Install guide',
    url: repoGuideUrl('install/docker-compose.md#5-create-the-first-admin-user'),
  },
  addSwitch: {
    label: 'Guide: add a switch',
    url: repoGuideUrl('admin/first-time-setup.md#4-add-the-first-switch'),
  },
  scanSchedules: {
    label: 'Guide: scan schedules',
    url: repoGuideUrl('admin/first-time-setup.md#6-configure-scan-schedules-optional'),
  },
  topology: {
    label: 'Guide: topology and inventory',
    url: repoGuideUrl('features.md#discovery--inventory'),
  },
  /** First-run guide: the scan step and the alert channel step. */
  firstScan: {
    label: 'Guide: run the first scan',
    url: repoGuideUrl('admin/first-time-setup.md#4-add-the-first-switch'),
  },
  alertChannel: {
    label: 'Guide: alert channels',
    url: repoGuideUrl('admin/first-time-setup.md#3-configure-email-alerts-optional'),
  },
  /** The first-time setup guide, linked from the first-run guide footer. */
  documentation: {
    label: 'Documentation',
    url: repoGuideUrl('admin/first-time-setup.md'),
  },
} as const satisfies Record<string, GuideLink>;

export const PAGE_HELP: Record<string, PageHelp> = {
  dashboard: {
    title: 'Dashboard',
    description:
      'The Dashboard gives you a live overview of your network. It shows total, active, and inactive device counts, a vendor distribution bar chart, an OS families pie chart, a devices-per-VLAN breakdown, and the time of the last scan. You can also trigger a manual scan and customise which widgets are visible.',
    commonTasks: [
      'View total device counts at a glance',
      'Trigger a manual scan with the "Start Scan" button',
      'Check when the last scan completed',
      'Customise visible widgets with the "Customize" button',
      'Monitor live scan progress in the AppBar chip',
    ],
    docsSlug: 'dashboard',
  },
  devices: {
    title: 'Devices',
    description:
      'The Devices page lists every network device discovered by NETMapper scans. You can search by MAC address, IP, vendor, hostname, port, or VLAN; filter by tags; view per-device change history; export all records to CSV; and run bulk delete or rescan actions. A mobile card view activates below the small breakpoint.',
    commonTasks: [
      'Search for a specific device by MAC or IP address',
      'Filter devices by tag using the tag filter bar',
      'View device change history with the History icon',
      'Export all devices to a CSV file',
      'Select multiple devices and run bulk actions',
    ],
    docsSlug: 'devices',
  },
  switches: {
    title: 'Switches',
    description:
      'The Switches page is where you manage the network switches NETMapper connects to. Add, edit, and delete switches; configure password or SSH key authentication; import switches in bulk from CSV, JSON, or YAML; and trigger manual scans. Each switch shows its active status and last scan time.',
    commonTasks: [
      'Add a new switch with the "Add Switch" button',
      'Edit switch credentials with the pencil icon',
      'Import switches from a CSV, JSON, or YAML file',
      'Trigger a manual scan with the "Start Scan" button',
      'Download the switch list as a CSV export',
    ],
    docsSlug: 'switches',
    sections: [
      {
        title: 'SSH host keys',
        body:
          'NETMapper checks the SSH host key of each switch before it logs in. If the key changed, or no key is trusted under the strict policy, the scan of that switch is refused and no credentials are sent. The switch then shows a "Key changed" or "Key untrusted" chip. Open the switch, compare the fingerprint in the SSH host key panel with the device, and trust the key only if they match.',
        linkUrl: SSH_HOST_KEYS_DOCS_URL,
        linkLabel: 'Read the SSH host keys guide',
      },
    ],
  },
  topology: {
    title: 'Topology',
    description:
      'The Topology page renders an interactive graph of your physical network built from LLDP/CDP neighbor data. Nodes represent managed switches; edges represent neighbor relationships with port labels. You can search and filter by name or VLAN, apply heatmap overlays (utilisation, errors, last-seen, VLAN), trace the L2 path between two switches, and bookmark views for later.',
    commonTasks: [
      'Pan and zoom the graph to explore your topology',
      'Search for a specific switch using the filter bar',
      'Apply a heatmap overlay to spot problem links',
      'Trace the L2 path between two switches',
      'Bookmark a useful view for quick access later',
    ],
    docsSlug: 'topology',
  },
  'ai-chat': {
    title: 'AI Chat',
    description:
      'The AI Chat page lets you ask a large language model questions about your network using natural language. The AI has access to your device inventory, switch list, alerts, VLANs, and neighbor data. Conversations are saved so you can revisit them. You can connect multiple AI providers (OpenAI, Anthropic, Gemini) in Settings.',
    commonTasks: [
      'Start a new conversation with the "New conversation" button',
      'Ask about current device counts or recent changes',
      'Query alert status or which switches have errors',
      'Copy a useful AI response to your clipboard',
      'Configure AI providers in Settings - AI',
    ],
    docsSlug: 'ai-chat',
  },
  schedules: {
    title: 'Schedules',
    description:
      'The Schedules sub-page lets you configure recurring automatic scans so NETMapper discovers network changes without manual intervention. You can create cron-based schedules, toggle them on and off, and delete schedules that are no longer needed.',
    commonTasks: [
      'Create a new recurring scan schedule',
      'Toggle a schedule on or off without deleting it',
      'Review when each schedule is next due to run',
      'Delete a schedule that is no longer needed',
    ],
    docsSlug: 'schedules',
  },
};
