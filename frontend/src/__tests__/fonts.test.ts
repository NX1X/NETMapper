// Guards the vendored font files in public/fonts (docs/fonts.md).
//
// The files are the makers' release files, unmodified. A changed file would
// be a Modified Version under the SIL OFL, so the test checks every file
// against SHA256SUMS, checks that each face ships its licence, and checks
// that index.css and index.html name files that exist.

import { createHash } from 'crypto';
import { existsSync, readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, resolve } from 'path';
import { describe, expect, it } from 'vitest';

const here = dirname(fileURLToPath(import.meta.url));
const frontend = resolve(here, '..', '..');
const fontsDir = resolve(frontend, 'public', 'fonts');

function sums(): { hash: string; file: string }[] {
  return readFileSync(resolve(fontsDir, 'SHA256SUMS'), 'utf-8')
    .split('\n')
    .filter((line) => line.trim() !== '')
    .map((line) => {
      const m = /^([0-9a-f]{64})\s+\*?(.+)$/.exec(line.trim());
      expect(m, `bad SHA256SUMS line: ${line}`).not.toBeNull();
      return { hash: m ? m[1] : '', file: m ? m[2] : '' };
    });
}

const EXPECTED = [
  { file: 'source-sans-3/SourceSans3VF-Upright.ttf.woff2', licence: 'source-sans-3/LICENSE.md' },
  { file: 'source-serif-4/SourceSerif4Display-Semibold.ttf.woff2', licence: 'source-serif-4/LICENSE.md' },
  { file: 'ibm-plex-mono/IBMPlexMono-Regular-Latin1.woff2', licence: 'ibm-plex-mono/LICENSE.txt' },
];

describe('vendored fonts (public/fonts)', () => {
  it('lists exactly the three font files in SHA256SUMS', () => {
    expect(sums().map((s) => s.file).sort()).toEqual(EXPECTED.map((e) => e.file).sort());
  });

  it('matches every sha256 in SHA256SUMS', () => {
    for (const { hash, file } of sums()) {
      const actual = createHash('sha256').update(readFileSync(resolve(fontsDir, file))).digest('hex');
      expect(actual, file).toBe(hash);
    }
  });

  it('ships the SIL OFL licence next to each face', () => {
    for (const { licence } of EXPECTED) {
      const path = resolve(fontsDir, licence);
      expect(existsSync(path), licence).toBe(true);
      expect(readFileSync(path, 'utf-8'), licence).toMatch(/SIL OPEN FONT LICENSE Version 1\.1/i);
    }
  });

  it('points every @font-face in index.css at a vendored file', () => {
    const css = readFileSync(resolve(frontend, 'src', 'index.css'), 'utf-8');
    const urls = [...css.matchAll(/url\("\/fonts\/([^"]+)"\)/g)].map((m) => m[1]);
    expect(urls.sort()).toEqual(EXPECTED.map((e) => e.file).sort());
    expect(css.match(/font-display:\s*swap/g)).toHaveLength(3);
  });

  it('preloads the sans and the serif face in index.html', () => {
    const html = readFileSync(resolve(frontend, 'index.html'), 'utf-8');
    for (const file of EXPECTED.slice(0, 2).map((e) => e.file)) {
      expect(html).toContain(`rel="preload" href="/fonts/${file}" as="font" type="font/woff2" crossorigin`);
    }
    expect(html).not.toMatch(/fonts\.googleapis|fonts\.gstatic/);
  });
});
