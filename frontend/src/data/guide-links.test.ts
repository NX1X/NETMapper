// Guards every guide link of the help registry (data/page-help.ts):
// - WELCOME_GUIDE_LINKS (first-admin setup step and Welcome dialog): each is
//   a well-formed https URL to a website guide page in WEBSITE_GUIDE_PAGES
//   (the only pages that exist) or to a file under docs/ on GitHub.
// - FEATURE_HINTS (the "?" cards) and PAGE_HELP (the help panel): each is a
//   file under docs/, opened from the guides bundled in the app.
//
// For every link the file must exist under docs/, and a #fragment must match
// a heading of that file, slugged the way GitHub does it. So a link works in
// the bundled guides and in "Open online" on GitHub.

import { existsSync, readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, resolve } from 'path';
import { describe, expect, it } from 'vitest';
import { REPO_DOCS_URL } from '../branding';
import { isReleaseVersion, sourceRef } from '../appVersion';
import { githubSlug, headingSlugs } from '../utils/githubSlug';
import { collectDocs } from '../../docs-bundle';
import {
  BUNDLED_DOCS_BASE,
  FEATURE_HINTS,
  PAGE_HELP,
  WEBSITE_DOCS_URL,
  WEBSITE_GUIDE_PAGES,
  WELCOME_GUIDE_LINKS,
  inAppDocHref,
  isDocPath,
  onlineDocUrl,
  repoGuideUrl,
  websiteGuideUrl,
  type DocRef,
} from './page-help';

const here = dirname(fileURLToPath(import.meta.url));
const docsDir = resolve(here, '..', '..', '..', 'docs');

/** Fail with a clear message unless `doc` names a file and heading under docs/. */
function expectDocResolves(doc: DocRef, where: string) {
  expect(isDocPath(doc.path), `${where}: bad guide path ${doc.path}`).toBe(true);
  const file = resolve(docsDir, doc.path);
  expect(existsSync(file), `${where}: docs/${doc.path} does not exist`).toBe(true);
  if (doc.anchor !== undefined) {
    const slugs = headingSlugs(readFileSync(file, 'utf-8'));
    expect(slugs.has(doc.anchor), `${where}: no heading #${doc.anchor} in docs/${doc.path}`).toBe(
      true
    );
  }
}

const welcomeLinks = Object.entries(WELCOME_GUIDE_LINKS);
const hints = Object.entries(FEATURE_HINTS);

/** Every DocRef in the registry, with where it is used. */
const registryRefs: [string, DocRef][] = [
  ...hints.flatMap(([key, hint]): [string, DocRef][] => [
    [`FEATURE_HINTS.${key}.guide`, hint.guide],
    [`FEATURE_HINTS.${key}.troubleshooting`, hint.troubleshooting],
  ]),
  ...Object.entries(PAGE_HELP).flatMap(([key, help]): [string, DocRef][] => [
    [`PAGE_HELP.${key}.guide`, help.guide],
    ...(help.sections ?? [])
      .filter((s) => s.doc)
      .map((s): [string, DocRef] => [`PAGE_HELP.${key}.sections.${s.title}`, s.doc!]),
  ]),
];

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
    expect(githubSlug("1. Can't log in (401)")).toBe('1-cant-log-in-401');
    expect([...headingSlugs('### 10. Prometheus cannot scrape `/metrics`')]).toEqual([
      '10-prometheus-cannot-scrape-metrics',
    ]);
  });

  it('builds in-app, bundled and online guide URLs', () => {
    expect(inAppDocHref({ path: 'user-guide.md', anchor: 'devices' })).toBe(
      '#/docs?path=user-guide.md&section=devices'
    );
    expect(inAppDocHref({ path: 'admin/ssh-host-keys.md' })).toBe(
      '#/docs?path=admin%2Fssh-host-keys.md'
    );
    expect(onlineDocUrl({ path: 'user-guide.md', anchor: 'devices' }, 'v0.3.0')).toBe(
      'https://github.com/NX1X/NETMapper/blob/v0.3.0/docs/user-guide.md#devices'
    );
    expect(BUNDLED_DOCS_BASE).toBe('/help/docs');
  });

  it('opens online at the release tag, or main for a dev build', () => {
    expect(isReleaseVersion('0.3.0')).toBe(true);
    expect(isReleaseVersion('0.3.0-rc.1')).toBe(true);
    expect(isReleaseVersion('dev')).toBe(false);
    expect(sourceRef('0.3.0')).toBe('v0.3.0');
    expect(sourceRef('dev')).toBe('main');
    expect(sourceRef('')).toBe('main');
  });

  it('accepts only plain guide paths under docs/', () => {
    expect(isDocPath('user-guide.md')).toBe(true);
    expect(isDocPath('admin/ssh-host-keys.md')).toBe(true);
    expect(isDocPath('../SECURITY.md')).toBe(false);
    expect(isDocPath('admin/../../x.md')).toBe(false);
    expect(isDocPath('/etc/passwd.md')).toBe(false);
    expect(isDocPath('https://example.com/a.md')).toBe(false);
    expect(isDocPath('api/openapi.json')).toBe(false);
  });
});

describe('WELCOME_GUIDE_LINKS', () => {
  it('has a label and a well-formed https URL for every link', () => {
    expect(welcomeLinks.length).toBeGreaterThan(0);
    for (const [key, link] of welcomeLinks) {
      expect(link.label.trim(), key).not.toBe('');
      const url = new URL(link.url);
      expect(url.protocol, key).toBe('https:');
      expect(url.search, key).toBe('');
    }
  });

  it.each(welcomeLinks)('%s points at a known guide', (key, link) => {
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
    expectDocResolves({ path: rel, anchor: fragment }, key);
  });
});

describe('FEATURE_HINTS', () => {
  it('covers every page that shows a "?" hint', () => {
    expect(Object.keys(FEATURE_HINTS).sort()).toEqual(
      [
        'admin',
        'advanced-settings',
        'alerting-settings',
        'alerts',
        'dashboard',
        'devices',
        'dhcp-sources',
        'schedules',
        'ssh-host-keys',
        'statistics',
        'switch-detail',
        'switches',
        'tools',
        'topology',
        'updates',
      ].sort()
    );
  });

  it.each(hints)('%s has a title, two sentences and both links', (_key, hint) => {
    expect(hint.title.trim()).not.toBe('');
    const sentences = hint.text.trim().split(/(?<=[.!?])\s+(?=[A-Z])/);
    expect(sentences, hint.text).toHaveLength(2);
    expect(hint.text.trim()).toMatch(/[.!?]$/);
    expect(hint.guide.label.trim()).not.toBe('');
    expect(hint.troubleshooting.label.trim()).not.toBe('');
    expect(hint.guide.path).toMatch(/\.md$/);
    expect(hint.troubleshooting.path).toMatch(/\.md$/);
  });

  it('uses no em or en dashes', () => {
    // U+2013 en dash and U+2014 em dash, built from code points.
    const dashes = new RegExp(`[${String.fromCodePoint(0x2013, 0x2014)}]`);
    for (const [key, hint] of hints) {
      expect(JSON.stringify(hint), key).not.toMatch(dashes);
    }
  });
});

describe('every registry guide link resolves', () => {
  it.each(registryRefs)('%s', (where, doc) => {
    expectDocResolves(doc, where);
  });

  it('the build bundles every guide the registry links to', () => {
    const bundled = new Set(collectDocs(docsDir).docs.map((d) => d.path));
    for (const [where, doc] of registryRefs) {
      expect(bundled.has(doc.path), `${where}: docs/${doc.path} is not bundled`).toBe(true);
    }
  });

  it('online links keep the GitHub anchor', () => {
    for (const [where, doc] of registryRefs) {
      const url = new URL(onlineDocUrl(doc, 'v0.3.0'));
      expect(url.origin, where).toBe('https://github.com');
      expect(url.pathname, where).toBe(`/NX1X/NETMapper/blob/v0.3.0/docs/${doc.path}`);
      expect(url.hash, where).toBe(doc.anchor ? `#${doc.anchor}` : '');
    }
  });
});
