// Public contact surfaces for NETMapper Core.
//
// Core is open source, so no maintainer email is hardcoded anywhere in the UI.
// The only email that may ever be shown is the operator-configured
// support_email from the organization profile; when that is unset, contact
// goes through the website form or the GitHub issue tracker.

export const WEBSITE_URL = 'https://netmapper.nx1xlab.dev';
export const CONTACT_URL = 'https://nx1xlab.dev/contact';
export const ISSUES_URL = 'https://github.com/NX1X/NETMapper/issues';
export const NEW_ISSUE_URL = `${ISSUES_URL}/new`;
/** The docs/ folder of the public repository, for guides the website does not host. */
export const REPO_DOCS_URL = 'https://github.com/NX1X/NETMapper/blob/main/docs';

export const CONTACT_LABEL = 'Contact NX1X LAB';

/**
 * Build a `mailto:` link to the operator's support address, optionally with a
 * prefilled subject and body. Falls back to the public contact form when no
 * operator email is configured.
 */
export function supportHref(
  orgSupportEmail?: string | null,
  subject?: string,
  body?: string
): string {
  if (!orgSupportEmail) return CONTACT_URL;
  const params: string[] = [];
  if (subject) params.push(`subject=${encodeURIComponent(subject)}`);
  if (body) params.push(`body=${encodeURIComponent(body)}`);
  return params.length > 0
    ? `mailto:${orgSupportEmail}?${params.join('&')}`
    : `mailto:${orgSupportEmail}`;
}

/** Link text matching supportHref(): the operator email, or a generic label. */
export function supportLabel(orgSupportEmail?: string | null): string {
  return orgSupportEmail || CONTACT_LABEL;
}

/** True when supportHref() would return an external URL rather than mailto:. */
export function isExternalSupportHref(orgSupportEmail?: string | null): boolean {
  return !orgSupportEmail;
}

/**
 * Public repositories for planned companion projects. All three are planned
 * and hold no code yet. Extensions only add features and options; they never
 * replace Core features.
 */
export const RELATED_PROJECTS: ReadonlyArray<{
  name: string;
  url: string;
  description: string;
}> = [
  {
    name: 'netmapper-cli',
    url: 'https://github.com/NX1X/netmapper-cli',
    description:
      'Command-line tool, later with an MCP server for AI assistants (read-only by default). Planned for 1.1.',
  },
  {
    name: 'netmapper-extension-sdk',
    url: 'https://github.com/NX1X/netmapper-extension-sdk',
    description: 'Toolkit for extension authors. First draft planned with 0.6.0.',
  },
  {
    name: 'netmapper-catalog',
    url: 'https://github.com/NX1X/netmapper-catalog',
    description: 'Public list of free extensions. Planned for 1.1.',
  },
];
