// Guards the global body rule in src/index.css.
//
// The Vite starter's `body { display: flex; place-items: center }` centred
// #root in the viewport. On a page shorter than the window (the Switches
// list at 1600x1000) that showed as an empty band of about 100px above the
// page title, and #root took its content width instead of the window width.
// jsdom does no layout, so the test reads the CSS source.

import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, resolve } from 'path';
import { describe, expect, it } from 'vitest';

const here = dirname(fileURLToPath(import.meta.url));
const css = readFileSync(resolve(here, '..', 'index.css'), 'utf-8');

function bodyRule(source: string): string {
  // Drop comments, then take the declarations of the top-level `body {}`.
  const plain = source.replace(/\/\*[\s\S]*?\*\//g, '');
  const match = plain.match(/(^|\n)body\s*\{([^}]*)\}/);
  expect(match, 'src/index.css has a body rule').not.toBeNull();
  return match ? match[2] : '';
}

describe('src/index.css body rule', () => {
  it('does not centre #root with flex layout', () => {
    const body = bodyRule(css);
    expect(body).not.toMatch(/display\s*:\s*flex/);
    expect(body).not.toMatch(/place-items\s*:/);
    expect(body).not.toMatch(/align-items\s*:\s*center/);
  });

  it('keeps the margin reset and the full-height minimum', () => {
    const body = bodyRule(css);
    expect(body).toMatch(/margin\s*:\s*0/);
    expect(body).toMatch(/min-height\s*:\s*100vh/);
  });
});
