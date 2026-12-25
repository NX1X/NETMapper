// Guards src/styles/print.css. jsdom does no print layout, so the test reads
// the CSS source and checks the rules that keep paper clean:
//   - app chrome is hidden: top bar, side drawer, buttons, the back-to-top
//     button, the accessibility widget (Sienna) and anything marked
//     data-no-print;
//   - black on white, table headers repeat, rows do not split, link URLs
//     are not printed;
//   - print-only content never shows on screen.

import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, resolve } from 'path';
import { describe, expect, it } from 'vitest';

const here = dirname(fileURLToPath(import.meta.url));
const css = readFileSync(resolve(here, '..', 'styles', 'print.css'), 'utf-8').replace(
  /\/\*[\s\S]*?\*\//g,
  '',
);

/** Text of the outer `@media <query> { ... }` block, braces balanced. */
function mediaBlock(query: string): string {
  const start = css.indexOf(`@media ${query}`);
  expect(start, `print.css has @media ${query}`).toBeGreaterThanOrEqual(0);
  const open = css.indexOf('{', start);
  let depth = 0;
  for (let i = open; i < css.length; i++) {
    if (css[i] === '{') depth++;
    if (css[i] === '}') depth--;
    if (depth === 0) return css.slice(open + 1, i);
  }
  return '';
}

/** Declarations of the first rule whose selector list contains `selector`. */
function ruleFor(block: string, selector: string): string {
  const re = /([^{}]+)\{([^{}]*)\}/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(block))) {
    const selectors = m[1].split(',').map((s) => s.trim());
    if (selectors.includes(selector)) return m[2];
  }
  return '';
}

describe('src/styles/print.css', () => {
  const print = mediaBlock('print');

  it.each([
    '.MuiAppBar-root',
    '.MuiDrawer-root',
    '.MuiFab-root',
    '.MuiButton-root',
    '.MuiIconButton-root',
    '.asw-widget',
    '.asw-menu',
    '.asw-menu-btn',
    '[id^="sienna"]',
    '[data-no-print="true"]',
  ])('hides %s on paper', (selector) => {
    expect(ruleFor(print, selector)).toMatch(/display\s*:\s*none\s*!important/);
  });

  it('prints black on white', () => {
    expect(ruleFor(print, 'body')).toMatch(/background\s*:\s*#fff/);
    expect(ruleFor(print, '*')).toMatch(/color\s*:\s*#000/);
  });

  it('repeats table headers and keeps rows on one page', () => {
    expect(ruleFor(print, 'thead')).toMatch(/display\s*:\s*table-header-group/);
    expect(ruleFor(print, 'tr')).toMatch(/break-inside\s*:\s*avoid/);
  });

  it('does not print link URLs', () => {
    expect(ruleFor(print, 'a[href]::after')).toMatch(/content\s*:\s*none/);
  });

  it('uses serif titles and mono data', () => {
    expect(ruleFor(print, 'h1')).toMatch(/Source Serif 4/);
    expect(ruleFor(print, '.nm-mono')).toMatch(/IBM Plex Mono/);
  });

  it('never shows print-only content on screen', () => {
    expect(ruleFor(mediaBlock('screen'), '.nm-print-only')).toMatch(/display\s*:\s*none/);
  });
});
