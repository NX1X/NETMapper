// Bundle the guides (docs/**/*.md) into the app build.
//
// The "?" hints and the help panel link to guides under docs/. This plugin
// copies every markdown file under docs/, and the images those files show,
// to dist/help/docs/, and writes dist/help/docs/manifest.json with the list.
// nginx serves them under /help/docs/ (frontend/nginx.conf), and the in-app
// guide viewer (src/pages/Docs.tsx) renders them. So each image carries the
// guides of its own version, and they work without internet access.
//
// The docs folder is ../docs next to frontend/ (the repository layout). The
// image build gets it as a named build context and copies it to /docs, which
// is ../docs of the /app work directory (frontend/Dockerfile).
// NETMAPPER_DOCS_DIR overrides the path.
//
// Node built-ins only: no new dependency.

import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, extname, join, posix, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Plugin } from 'vite';

const here = dirname(fileURLToPath(import.meta.url));

/** Served path of the bundled guides. Must match BUNDLED_DOCS_BASE in src/data/page-help.ts. */
export const BUNDLED_DOCS_BASE = '/help/docs';

const IMAGE_TYPES: Record<string, string> = {
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
};

export interface BundledDoc {
  /** Path under docs/, with forward slashes. */
  path: string;
  /** Text of the first "# " heading, or the path. */
  title: string;
}

export interface DocsBundle {
  docs: BundledDoc[];
  /** Images that a bundled guide shows, paths under docs/. */
  images: string[];
}

export function defaultDocsDir(): string {
  return process.env.NETMAPPER_DOCS_DIR
    ? resolve(process.env.NETMAPPER_DOCS_DIR)
    : resolve(here, '..', 'docs');
}

function walk(dir: string, out: string[]): void {
  for (const name of readdirSync(dir).sort()) {
    if (name.startsWith('.')) continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
}

function toPosix(path: string): string {
  return path.split(sep).join('/');
}

function firstHeading(markdown: string): string | null {
  const m = /^#\s+(.+?)\s*#*\s*$/m.exec(markdown);
  return m ? m[1] : null;
}

/** Relative image paths that a markdown file shows (![alt](src) and <img src>). */
export function imageRefs(markdown: string): string[] {
  const refs: string[] = [];
  for (const m of markdown.matchAll(/!\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g)) {
    refs.push(m[1]);
  }
  for (const m of markdown.matchAll(/<img\s[^>]*src=["']([^"']+)["']/gi)) {
    refs.push(m[1]);
  }
  return refs.filter((r) => !/^[a-z][a-z0-9+.-]*:/i.test(r) && !r.startsWith('/'));
}

/** Read docs/: every markdown file and the images they show. */
export function collectDocs(docsDir: string): DocsBundle {
  const hint =
    'The image build needs it as a build context: ' +
    'docker build --build-context docs=docs -f frontend/Dockerfile frontend';
  if (!existsSync(docsDir) || !statSync(docsDir).isDirectory()) {
    throw new Error(`docs-bundle: the docs folder ${docsDir} does not exist. ${hint}`);
  }
  const files: string[] = [];
  walk(docsDir, files);
  const docs: BundledDoc[] = [];
  const images = new Set<string>();
  for (const file of files) {
    if (extname(file) !== '.md') continue;
    const rel = toPosix(relative(docsDir, file));
    const text = readFileSync(file, 'utf-8');
    docs.push({ path: rel, title: firstHeading(text) ?? rel });
    for (const ref of imageRefs(text)) {
      const target = posix.normalize(posix.join(posix.dirname(rel), ref.split('#')[0]));
      if (target.startsWith('..') || !(extname(target).toLowerCase() in IMAGE_TYPES)) continue;
      if (existsSync(join(docsDir, target))) images.add(target);
    }
  }
  if (docs.length === 0) {
    throw new Error(`docs-bundle: no markdown files under ${docsDir}. ${hint}`);
  }
  return { docs, images: [...images].sort() };
}

/** Vite plugin: emit the guides into the build, and serve them in dev. */
export function bundledDocs(docsDir: string = defaultDocsDir()): Plugin {
  return {
    name: 'netmapper-bundled-docs',
    generateBundle() {
      const bundle = collectDocs(docsDir);
      const prefix = BUNDLED_DOCS_BASE.slice(1);
      for (const path of [...bundle.docs.map((d) => d.path), ...bundle.images]) {
        this.emitFile({
          type: 'asset',
          fileName: `${prefix}/${path}`,
          source: readFileSync(join(docsDir, path)),
        });
      }
      this.emitFile({
        type: 'asset',
        fileName: `${prefix}/manifest.json`,
        source: JSON.stringify({ docs: bundle.docs, images: bundle.images }, null, 2) + '\n',
      });
    },
    configureServer(server) {
      server.middlewares.use(BUNDLED_DOCS_BASE, (req, res, next) => {
        const urlPath = decodeURIComponent((req.url ?? '/').split('?')[0]).replace(/^\/+/, '');
        let bundle: DocsBundle;
        try {
          bundle = collectDocs(docsDir);
        } catch {
          next();
          return;
        }
        if (urlPath === 'manifest.json') {
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          res.end(JSON.stringify({ docs: bundle.docs, images: bundle.images }));
          return;
        }
        // Serve only files in the list: no path outside docs/.
        const isDoc = bundle.docs.some((d) => d.path === urlPath);
        if (!isDoc && !bundle.images.includes(urlPath)) {
          res.statusCode = 404;
          res.end('Not found');
          return;
        }
        res.setHeader(
          'Content-Type',
          isDoc ? 'text/markdown; charset=utf-8' : IMAGE_TYPES[extname(urlPath).toLowerCase()],
        );
        res.end(readFileSync(join(docsDir, urlPath)));
      });
    },
  };
}
