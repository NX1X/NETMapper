// Guards the vendored Sienna accessibility widget in public/vendor/sienna
// (docs/sienna.md).
//
// The files are the release files, unmodified, and byte for byte the same
// as the website's copies. The test checks each sha256, checks the licences,
// and checks that index.html loads the widget only from this origin.

import { createHash } from 'crypto';
import { readFileSync, readdirSync, statSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join, relative, resolve } from 'path';
import { describe, expect, it } from 'vitest';

const here = dirname(fileURLToPath(import.meta.url));
const frontend = resolve(here, '..', '..');
const siennaDir = resolve(frontend, 'public', 'vendor', 'sienna');
const html = readFileSync(resolve(frontend, 'index.html'), 'utf-8');

// Keep in step with the table in docs/sienna.md.
const SHA256: Record<string, string> = {
  'LICENSE': '33be17cb97c4056ed32ec14e17c7b507e59a0a1db65c12581b6b6424c0866ec9',
  'sienna.js': '47fd92698b1b60e752d14fb2331683491675d6af9f06007cd4523f0be7ea7846',
  'sienna.js.sha256': '65548bcc0dc566085615ecb4033a7f8bde99eb623a444a773656862eaca3fbab',
  'fonts/OFL.txt': 'caafcccfb70fc72458fcbda812ec8f0a06cb300cbabb87eabbb30b946124394b',
  'fonts/OpenDyslexic-Regular.woff': '7465efa8054da355ee52d1c0404bab60cb2fe1eabfc1cfcecfc37679be4ecb58',
  'fonts/OpenDyslexic-Regular.woff2': '0441bc21071e42db57c217f93fbc48d3b55a2987c02814c94dc93621c42e8695',
};

function listFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? listFiles(path) : [relative(siennaDir, path)];
  });
}

function scriptTags(source: string): string[] {
  return [...source.matchAll(/<script\b[^>]*>/g)].map((m) => m[0]);
}

describe('vendored Sienna widget (public/vendor/sienna)', () => {
  it('holds exactly the release files and the font files', () => {
    expect(listFiles(siennaDir).sort()).toEqual(Object.keys(SHA256).sort());
  });

  it('matches every recorded sha256', () => {
    for (const [file, hash] of Object.entries(SHA256)) {
      const actual = createHash('sha256').update(readFileSync(resolve(siennaDir, file))).digest('hex');
      expect(actual, file).toBe(hash);
    }
  });

  it('matches the checksum file of the release', () => {
    const line = readFileSync(resolve(siennaDir, 'sienna.js.sha256'), 'utf-8').trim();
    expect(line).toBe(`${SHA256['sienna.js']}  sienna.js`);
  });

  it('ships the MIT licence and the font licence', () => {
    expect(readFileSync(resolve(siennaDir, 'LICENSE'), 'utf-8')).toMatch(/Copyright 2025 Benny Luk/);
    expect(readFileSync(resolve(siennaDir, 'LICENSE'), 'utf-8')).toMatch(/Permission is hereby granted, free of charge/);
    expect(readFileSync(resolve(siennaDir, 'fonts', 'OFL.txt'), 'utf-8')).toMatch(/SIL OPEN FONT LICENSE Version 1\.1/i);
  });
});

describe('index.html loads Sienna from this origin only', () => {
  it('has one deferred classic script tag for /vendor/sienna/sienna.js', () => {
    const tags = scriptTags(html).filter((tag) => tag.includes('sienna'));
    expect(tags).toHaveLength(1);
    expect(tags[0]).toMatch(/\ssrc="\/vendor\/sienna\/sienna\.js"/);
    expect(tags[0]).toMatch(/\sdefer\b/);
    expect(tags[0]).not.toMatch(/type="module"/);
  });

  it('names no other host in any script src', () => {
    for (const tag of scriptTags(html)) {
      const src = /\ssrc="([^"]+)"/.exec(tag)?.[1];
      expect(src, tag).toBeDefined();
      // Same-origin absolute paths only: no scheme, no protocol-relative URL.
      expect(src, tag).toMatch(/^\/(?!\/)/);
      expect(src, tag).not.toMatch(/:/);
    }
  });

  it('has no inline script, so script-src stays self only', () => {
    const inline = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)].filter(
      (m) => m[1].trim() !== '',
    );
    expect(inline).toHaveLength(0);
    const csp = /http-equiv="Content-Security-Policy"\s+content="([^"]+)"/.exec(html)?.[1] ?? '';
    expect(csp).toMatch(/script-src 'self';/);
    expect(csp).not.toMatch(/unsafe-eval/);
  });

  it('places the widget at the bottom left with the app language', () => {
    const tag = scriptTags(html).find((t) => t.includes('sienna')) ?? '';
    expect(tag).toMatch(/data-asw-position="bottom-left"/);
    expect(tag).toMatch(/data-asw-lang="en"/);
  });
});

describe('sienna.js calls no other host', () => {
  it('names no URL except its upstream link and the SVG namespace', () => {
    const js = readFileSync(resolve(siennaDir, 'sienna.js'), 'utf-8');
    const urls = new Set([...js.matchAll(/https?:\/\/[A-Za-z0-9.\-/_]+/g)].map((m) => m[0]));
    expect([...urls].sort()).toEqual([
      'http://www.w3.org/2000/svg',
      'https://github.com/bennyluk/Sienna-Accessibility-Widget',
    ]);
  });
});
