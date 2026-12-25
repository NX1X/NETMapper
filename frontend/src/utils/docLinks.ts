// Where a link inside a bundled guide goes.
//
// - "#anchor" and relative links to another bundled guide stay in the app
//   (the guide viewer, same tab).
// - A relative link to another file of the repository (for example
//   ../SECURITY.md or api/openapi.json) opens that file on GitHub, at the
//   source of this build.
// - http, https and mailto links open as external links.
// - Anything else (javascript:, data:, an unknown scheme) is not a link.

import {
  BUNDLED_DOCS_BASE,
  inAppDocHref,
  isDocPath,
  onlineDocUrl,
  onlineRepoFileUrl,
} from '../data/page-help';

/** The guide shown when the route names none. */
export const DEFAULT_DOC = 'user-guide.md';

export interface DocRoute {
  path: string;
  section?: string;
}

/** Read path and section from a hash like "#/docs?path=a.md&section=b". */
export function parseDocsHash(hash: string): DocRoute {
  const q = hash.indexOf('?');
  const params = new URLSearchParams(q === -1 ? '' : hash.slice(q + 1));
  return {
    path: params.get('path') || DEFAULT_DOC,
    section: params.get('section') || undefined,
  };
}

export type ResolvedLink =
  | { kind: 'internal'; href: string }
  | { kind: 'external'; href: string }
  | { kind: 'none' };

/** Join and normalize a relative path against the folder of `fromPath`. */
export function joinDocPath(fromPath: string, rel: string): string {
  const parts = fromPath.split('/').slice(0, -1);
  for (const seg of rel.split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') parts.push('..');
    else parts.push(seg);
  }
  // Collapse "dir/.." pairs; leading ".." stay (outside docs/).
  const out: string[] = [];
  for (const seg of parts) {
    if (seg === '..' && out.length > 0 && out[out.length - 1] !== '..') out.pop();
    else out.push(seg);
  }
  return out.join('/');
}

export function resolveDocLink(
  currentPath: string,
  href: string,
  bundled: ReadonlySet<string>,
  ref?: string,
): ResolvedLink {
  const target = href.trim();
  if (target === '') return { kind: 'none' };

  const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(target);
  if (scheme) {
    const s = scheme[1].toLowerCase();
    if (s === 'http' || s === 'https' || s === 'mailto') return { kind: 'external', href: target };
    return { kind: 'none' };
  }
  if (target.startsWith('//')) return { kind: 'none' };

  const hashAt = target.indexOf('#');
  const pathPart = hashAt === -1 ? target : target.slice(0, hashAt);
  const anchor = hashAt === -1 ? undefined : target.slice(hashAt + 1) || undefined;

  if (pathPart === '') {
    return { kind: 'internal', href: inAppDocHref({ path: currentPath, anchor }) };
  }

  let resolved: string;
  try {
    resolved = joinDocPath(currentPath, decodeURIComponent(pathPart.split('?')[0]));
  } catch {
    return { kind: 'none' };
  }

  if (pathPart.startsWith('/') || resolved.startsWith('..')) {
    // Outside docs/: a file of the repository, on GitHub.
    const inRepo = pathPart.startsWith('/')
      ? pathPart.replace(/^\/+/, '')
      : joinDocPath(`docs/${currentPath}`, decodeURIComponent(pathPart));
    if (inRepo.startsWith('..') || inRepo === '') return { kind: 'none' };
    return {
      kind: 'external',
      href: onlineRepoFileUrl(inRepo, ref) + (anchor ? `#${anchor}` : ''),
    };
  }

  if (isDocPath(resolved) && bundled.has(resolved)) {
    return { kind: 'internal', href: inAppDocHref({ path: resolved, anchor }) };
  }
  return { kind: 'external', href: onlineDocUrl({ path: resolved, anchor }, ref) };
}

/** Image source for a relative image in a guide, if the build bundled it. */
export function resolveDocImage(
  currentPath: string,
  src: string,
  bundledImages: ReadonlySet<string>,
): string | null {
  if (/^[a-z][a-z0-9+.-]*:/i.test(src) || src.startsWith('/')) return null;
  const resolved = joinDocPath(currentPath, src.split('#')[0]);
  return bundledImages.has(resolved) ? `${BUNDLED_DOCS_BASE}/${resolved}` : null;
}
