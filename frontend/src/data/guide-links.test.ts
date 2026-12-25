// Guards the guide links of the first-admin setup step and the Welcome
// dialog (WELCOME_GUIDE_LINKS in page-help.ts).
//
// Each link must be a well-formed https URL that points at either:
// - a website guide page in WEBSITE_GUIDE_PAGES (the only pages that exist), or
// - a file under docs/ in this repository; a #fragment must match a heading
//   of that file, slugged the way GitHub does it.

import { existsSync, readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, resolve } from 'path';
import { describe, expect, it } from 'vitest';
import { REPO_DOCS_URL } from '../branding';
import {
  WEBSITE_DOCS_URL,
  WEBSITE_GUIDE_PAGES,
  WELCOME_GUIDE_LINKS,
  repoGuideUrl,
  websiteGuideUrl,
} from './page-help';

const here = dirname(fileURLToPath(import.meta.url));
const docsDir = resolve(here, '..', '..', '..', 'docs');

/** GitHub heading anchor: lower case, drop punctuation, spaces to hyphens. */
function githubSlug(heading: string): string {
  return heading
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .replace(/\s/g, '-');
}

function headingSlugs(markdown: string): Set<string> {
  const slugs = new Set<string>();
  let inFence = false;
  for (const line of markdown.split('\n')) {
    if (line.startsWith('```')) inFence = !inFence;
    if (inFence) continue;
    const m = /^#{1,6}\s+(.+?)\s*#*\s*$/.exec(line);
    if (m) slugs.add(githubSlug(m[1]));
  }
  return slugs;
}

const links = Object.entries(WELCOME_GUIDE_LINKS);

describe('guide link helpers', () => {
  it('build website and repository URLs', () => {
    expect(websiteGuideUrl('install')).toBe('https://netmapper.nx1xlab.dev/docs/install');
    expect(repoGuideUrl('features.md')).toBe(
      'https://github.com/NX1X/NETMapper/blob/main/docs/features.md'
    );
  });

  it('slugs headings like GitHub', () => {
    expect(githubSlug('4. Add the first switch')).toBe('4-add-the-first-switch');
    expect(githubSlug('Discovery + inventory')).toBe('discovery--inventory');
  });
});

describe('WELCOME_GUIDE_LINKS', () => {
  it('has a label and a well-formed https URL for every link', () => {
    expect(links.length).toBeGreaterThan(0);
    for (const [key, link] of links) {
      expect(link.label.trim(), key).not.toBe('');
      const url = new URL(link.url);
      expect(url.protocol, key).toBe('https:');
      expect(url.search, key).toBe('');
    }
  });

  it.each(links)('%s points at a known guide', (_key, link) => {
    const [base, fragment] = link.url.split('#');
    if (base.startsWith(`${WEBSITE_DOCS_URL}/`)) {
      const page = base.slice(WEBSITE_DOCS_URL.length + 1);
      expect(WEBSITE_GUIDE_PAGES as readonly string[]).toContain(page);
      expect(fragment).toBeUndefined();
      return;
    }
    expect(base.startsWith(`${REPO_DOCS_URL}/`), `unknown host or path: ${link.url}`).toBe(
      true
    );
    const rel = decodeURIComponent(base.slice(REPO_DOCS_URL.length + 1));
    expect(rel).toMatch(/\.md$/);
    expect(rel).not.toContain('..');
    const file = resolve(docsDir, rel);
    expect(existsSync(file), `docs/${rel} does not exist`).toBe(true);
    if (fragment !== undefined) {
      const slugs = headingSlugs(readFileSync(file, 'utf-8'));
      expect(slugs.has(fragment), `no heading #${fragment} in docs/${rel}`).toBe(true);
    }
  });
});
