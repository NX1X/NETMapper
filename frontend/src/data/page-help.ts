// Help texts and guide links, in one registry:
// - FEATURE_HINTS: the "?" card next to a page or feature title,
// - PAGE_HELP: the ContextHelpDrawer (help panel and tour),
// - WELCOME_GUIDE_LINKS: the first-admin setup step and the Welcome dialog.
//
// Guides are the markdown files under docs/ in the repository. The image
// build copies them into the app (vite plugin in frontend/docs-bundle.ts),
// so the app serves the guides of the version it runs, also without
// internet access. "Open online" opens the same file on GitHub at the
// release tag, or main for a dev build.
//
// guide-links.test.ts checks every link here: the file must exist under
// docs/ and an anchor must match one of its headings.

import { REPO_DOCS_URL, WEBSITE_URL } from '../branding';
import { sourceRef } from '../appVersion';

// ---------------------------------------------------------------------------
// Guide references and URL helpers
// ---------------------------------------------------------------------------

/** A guide under docs/: a file path and an optional heading anchor. */
export interface DocRef {
  /** Path under docs/, for example "admin/ssh-host-keys.md". */
  path: string;
  /** GitHub heading anchor, without "#". */
  anchor?: string;
}

/** A guide link with visible text. */
export interface DocLink extends DocRef {
  label: string;
}

/** Served path of the bundled guides (frontend/docs-bundle.ts). */
export const BUNDLED_DOCS_BASE = '/help/docs';

/** List of the bundled guides, written by the build. */
export const BUNDLED_DOCS_MANIFEST = `${BUNDLED_DOCS_BASE}/manifest.json`;

/** App route of the in-app guide viewer (pages/Docs.tsx). */
export const DOCS_ROUTE = 'docs';

/** Repository on GitHub, for "Open online". */
export const REPO_URL = 'https://github.com/NX1X/NETMapper';

/** Safe guide path: segments of letters, digits, "_", "-" and ".", ending .md. */
const DOC_PATH_RE = /^(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*\/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*\.md$/;

/** True if `path` is a well-formed guide path under docs/ (no "..", no scheme). */
export function isDocPath(path: string): boolean {
  return DOC_PATH_RE.test(path) && !path.split('/').includes('..');
}

/** In-app link (hash route) that opens a guide in the guide viewer. */
export function inAppDocHref(doc: DocRef): string {
  const params = new URLSearchParams({ path: doc.path });
  if (doc.anchor) params.set('section', doc.anchor);
  return `#/${DOCS_ROUTE}?${params.toString()}`;
}

/** URL of the bundled markdown file, served by the app itself. */
export function bundledDocUrl(path: string): string {
  return `${BUNDLED_DOCS_BASE}/${path}`;
}

/**
 * The same guide on GitHub, at the source of this build: the release tag,
 * or main for a dev build. `ref` is for tests.
 */
export function onlineDocUrl(doc: DocRef, ref: string = sourceRef()): string {
  const anchor = doc.anchor ? `#${doc.anchor}` : '';
  return `${REPO_URL}/blob/${ref}/docs/${doc.path}${anchor}`;
}

/** A file of the repository outside docs/ (for example SECURITY.md) on GitHub. */
export function onlineRepoFileUrl(pathInRepo: string, ref: string = sourceRef()): string {
  return `${REPO_URL}/blob/${ref}/${pathInRepo}`;
}

// ---------------------------------------------------------------------------
// Website and repository links (setup step and Welcome dialog)
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Feature hints: the "?" card next to a page or feature title
// ---------------------------------------------------------------------------

export interface FeatureHint {
  /** Name of the page or feature. */
  title: string;
  /** Two sentences: what the page or feature does. */
  text: string;
  /** The guide for this page or feature. */
  guide: DocLink;
  /** Where to look when it does not work. */
  troubleshooting: DocLink;
}

const USER_GUIDE = 'user-guide.md';
const TROUBLESHOOTING = 'troubleshooting/top-20.md';

/** General troubleshooting list, for pages without a specific entry. */
const TROUBLESHOOTING_GENERAL: DocLink = {
  label: 'Troubleshooting',
  path: TROUBLESHOOTING,
};

function userGuide(label: string, anchor: string): DocLink {
  return { label, path: USER_GUIDE, anchor };
}

function troubleshooting(anchor: string): DocLink {
  return { label: 'Troubleshooting', path: TROUBLESHOOTING, anchor };
}

export const FEATURE_HINTS = {
  dashboard: {
    title: 'Dashboard',
    text:
      'The Dashboard shows an overview of the network from the last scans: device counts, vendors, operating systems and VLANs. Start a scan of all active switches here, and choose which widgets to show.',
    guide: userGuide('Dashboard', 'dashboard'),
    troubleshooting: troubleshooting('2-scan-never-finishes-stuck-pending'),
  },
  switches: {
    title: 'Switches',
    text:
      'This page lists the switches that NETMapper logs in to over SSH, to read their MAC, ARP and neighbor tables. Add a switch, import many from a file, or open one to see its details.',
    guide: userGuide('Switches', 'switches'),
    troubleshooting: troubleshooting('16-permission-denied-on-switch-ssh'),
  },
  'switch-detail': {
    title: 'Switch detail',
    text:
      'This page shows one switch: its health, its ports, port history and traffic, and its SSH host key. From here you open its MAC table and LLDP neighbors.',
    guide: userGuide('Switch detail', 'switch-detail'),
    troubleshooting: troubleshooting('8-switch-shows-as-down-but-i-can-ping-it'),
  },
  devices: {
    title: 'Devices',
    text:
      'This page lists every device that the scans found, with its MAC and IP address, vendor, switch port and VLAN. Search, tag and export devices, or open the history of one device.',
    guide: userGuide('Devices', 'devices'),
    troubleshooting: troubleshooting('19-devices-grid-is-slow-with-a-large-inventory'),
  },
  topology: {
    title: 'Topology',
    text:
      'The graph shows how the switches connect, built from the LLDP and CDP neighbor data of the scans. Filter it, color the links with a heatmap, or trace the layer 2 path between two switches.',
    guide: userGuide('Topology', 'topology'),
    troubleshooting: troubleshooting('18-topology-page-renders-no-nodes'),
  },
  statistics: {
    title: 'Statistics',
    text:
      'This page shows read-only figures for the last 14 days: inventory churn, switch health and alert volume. It reads the live database and updates every 30 seconds.',
    guide: userGuide('Statistics', 'statistics'),
    troubleshooting: TROUBLESHOOTING_GENERAL,
  },
  alerts: {
    title: 'Alerts',
    text:
      'This page lists the alerts that the alert rules raised, for example a new or a missing device. Acknowledge an alert when someone handles it, and check where each alert was delivered.',
    guide: userGuide('Alerts', 'alerts'),
    troubleshooting: TROUBLESHOOTING_GENERAL,
  },
  schedules: {
    title: 'Schedules',
    text:
      'A scan schedule scans one switch or all switches again after a fixed interval, without a person. Turn a schedule on or off, or change its interval, here.',
    guide: userGuide('Schedules', 'schedules'),
    troubleshooting: troubleshooting('2-scan-never-finishes-stuck-pending'),
  },
  'alerting-settings': {
    title: 'Alerting settings',
    text:
      'Alert rules decide when NETMapper raises an alert, and notification channels decide where it goes: email, Slack, Teams, a webhook and others. Use Send test to check a channel before you rely on it.',
    guide: userGuide('Alerting settings', 'alerting-settings'),
    troubleshooting: {
      label: 'Troubleshooting: test a webhook',
      path: 'integrations/webhooks.md',
      anchor: 'testing-the-channel',
    },
  },
  'dhcp-sources': {
    title: 'DHCP sources',
    text:
      'A DHCP source connects NETMapper to a DHCP server, such as Kea or Windows DHCP, to read its leases. The leases add hostnames and IP addresses to the devices that the scans found.',
    guide: userGuide('DHCP sources', 'dhcp-sources'),
    troubleshooting: troubleshooting('3-dhcp-source-test-connection-fails'),
  },
  'ssh-host-keys': {
    title: 'SSH host keys',
    text:
      'Every SSH device has a key that proves who it is. NETMapper stops a scan before login when the key changes, so your password never goes to a look-alike.',
    guide: { label: 'SSH host keys', path: 'admin/ssh-host-keys.md' },
    troubleshooting: troubleshooting('21-scan-fails-ssh-host-key-changed-or-not-trusted'),
  },
  admin: {
    title: 'Admin console',
    text:
      'The Admin console manages users, roles and permissions, and shows the audit log of every change. Only administrators can open it.',
    guide: userGuide('Admin console', 'admin-console'),
    troubleshooting: troubleshooting('1-cant-log-in-401'),
  },
  'advanced-settings': {
    title: 'Advanced settings',
    text:
      'These are the operating values of the server, such as cooldowns, rate limits, retention and session lifetime. A value saved here wins over the start value in the .env file.',
    guide: userGuide('Advanced settings', 'advanced-settings'),
    troubleshooting: troubleshooting('10-prometheus-cannot-scrape-metrics'),
  },
  updates: {
    title: 'Updates',
    text:
      'This page shows whether a newer NETMapper release exists, with its release notes and the values for scripts/upgrade.sh. NETMapper does not install the update itself: you run the upgrade on the server.',
    guide: userGuide('Updates', 'updates'),
    troubleshooting: {
      label: 'Upgrade guide: rollback',
      path: 'operations/upgrade.md',
      anchor: 'rollback',
    },
  },
  tools: {
    title: 'Network tools',
    text:
      'DNS lookup, ping, traceroute, port scan and an MTU probe run from the NETMapper server, so the results show the path from the server, not from your browser. A run continues in the background and its result appears in Recent runs.',
    guide: userGuide('Network tools', 'network-tools'),
    troubleshooting: TROUBLESHOOTING_GENERAL,
  },
} as const satisfies Record<string, FeatureHint>;

export type FeatureHintKey = keyof typeof FEATURE_HINTS;

// ---------------------------------------------------------------------------
// Help panel (ContextHelpDrawer)
// ---------------------------------------------------------------------------

export interface PageHelp {
  /** Display title used as the drawer heading. */
  title: string;
  /** One-paragraph description of what the page does. */
  description: string;
  /** 3-5 bullet points covering the most common tasks a user performs here. */
  commonTasks: string[];
  /** The guide for this page, opened in the in-app guide viewer. */
  guide: DocRef;
  /** Optional extra topics, each a short paragraph with an optional guide link. */
  sections?: PageHelpSection[];
}

export interface PageHelpSection {
  title: string;
  body: string;
  /** A guide about this topic, opened in the in-app guide viewer. */
  doc?: DocRef;
  linkLabel?: string;
}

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
    guide: FEATURE_HINTS.dashboard.guide,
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
    guide: FEATURE_HINTS.devices.guide,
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
    guide: FEATURE_HINTS.switches.guide,
    sections: [
      {
        title: 'SSH host keys',
        body:
          'NETMapper checks the SSH host key of each switch before it logs in. If the key changed, or no key is trusted under the strict policy, the scan of that switch is refused and no credentials are sent. The switch then shows a "Key changed" or "Key untrusted" chip. Open the switch, compare the fingerprint in the SSH host key panel with the device, and trust the key only if they match.',
        doc: FEATURE_HINTS['ssh-host-keys'].guide,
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
    guide: FEATURE_HINTS.topology.guide,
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
    guide: { path: 'features.md', anchor: 'ai-assistant' },
  },
  schedules: {
    title: 'Schedules',
    description:
      'The Schedules sub-page lets you configure recurring automatic scans so NETMapper discovers network changes without manual intervention. A schedule scans one switch or all switches after a fixed interval. You can create schedules, toggle them on and off, and delete schedules that are no longer needed.',
    commonTasks: [
      'Create a new recurring scan schedule',
      'Toggle a schedule on or off without deleting it',
      'Review when each schedule is next due to run',
      'Delete a schedule that is no longer needed',
    ],
    guide: FEATURE_HINTS.schedules.guide,
  },
  updates: {
    title: 'Updates',
    description:
      'The Updates page shows the running version, the latest release and its release notes. When an update exists, it shows the upgrade steps with the four release.env values. NETMapper never runs the upgrade itself.',
    commonTasks: [
      'Check if a newer release exists with "Check now"',
      'Read the release notes and any Breaking warning',
      'Copy the release.env values for scripts/upgrade.sh',
      'Open the upgrade guide',
    ],
    guide: { path: 'operations/upgrade.md', anchor: 'update-from-the-ui' },
  },
};
