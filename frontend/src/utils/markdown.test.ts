// The minimal markdown parser for the bundled guides.

import { readFileSync, readdirSync, statSync } from 'fs';
import { dirname, join, resolve } from 'path';
import { fileURLToPath } from 'url';
import { describe, expect, it } from 'vitest';
import { parseInline, parseMarkdown } from './markdown';

describe('parseMarkdown', () => {
  it('parses headings, paragraphs, rules and code fences', () => {
    const blocks = parseMarkdown(
      '# Title\n\nFirst line\nsecond line.\n\n---\n\n```bash\necho "<b>"\n```\n'
    );
    expect(blocks).toEqual([
      { type: 'heading', level: 1, text: 'Title' },
      { type: 'paragraph', text: 'First line second line.' },
      { type: 'rule' },
      { type: 'code', lang: 'bash', text: 'echo "<b>"' },
    ]);
  });

  it('parses lists with nested items and continuation lines', () => {
    const blocks = parseMarkdown('- one\n  more\n- two\n  - inner\n\n1. a\n2. b\n');
    expect(blocks).toHaveLength(2);
    const [ul, ol] = blocks;
    expect(ul).toMatchObject({ type: 'list', ordered: false });
    if (ul.type !== 'list') throw new Error('not a list');
    expect(ul.items[0]).toEqual([{ type: 'paragraph', text: 'one more' }]);
    expect(ul.items[1][1]).toMatchObject({ type: 'list', ordered: false });
    expect(ol).toMatchObject({ type: 'list', ordered: true, start: 1 });
  });

  it('parses tables and quotes, and drops HTML comments', () => {
    const blocks = parseMarkdown(
      '<!-- hidden -->\n| A | B |\n|---|---|\n| `x\\|y` | 2 |\n\n> quoted\n'
    );
    expect(blocks[0]).toEqual({ type: 'table', header: ['A', 'B'], rows: [['`x|y`', '2']] });
    expect(blocks[1]).toEqual({ type: 'quote', blocks: [{ type: 'paragraph', text: 'quoted' }] });
  });

  it('keeps raw HTML as text', () => {
    const blocks = parseMarkdown('<script>alert(1)</script>\n');
    expect(blocks).toEqual([{ type: 'paragraph', text: '<script>alert(1)</script>' }]);
    expect(parseInline('<img src=x onerror=alert(1)>')).toEqual([
      { type: 'text', text: '<img src=x onerror=alert(1)>' },
    ]);
  });

  it('parses every guide under docs/ without throwing', () => {
    const docsDir = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'docs');
    const files: string[] = [];
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        const full = join(dir, name);
        if (statSync(full).isDirectory()) walk(full);
        else if (name.endsWith('.md')) files.push(full);
      }
    };
    walk(docsDir);
    expect(files.length).toBeGreaterThan(10);
    for (const file of files) {
      expect(parseMarkdown(readFileSync(file, 'utf-8')).length, file).toBeGreaterThan(0);
    }
  });
});

describe('parseInline', () => {
  it('parses code, links, images, bold and italic', () => {
    expect(parseInline('Run `npm ci` and **save** the *file*.')).toEqual([
      { type: 'text', text: 'Run ' },
      { type: 'code', text: 'npm ci' },
      { type: 'text', text: ' and ' },
      { type: 'strong', children: [{ type: 'text', text: 'save' }] },
      { type: 'text', text: ' the ' },
      { type: 'em', children: [{ type: 'text', text: 'file' }] },
      { type: 'text', text: '.' },
    ]);
    expect(parseInline('[Guide](a.md#b) ![Shot](img.png)')).toEqual([
      { type: 'link', href: 'a.md#b', children: [{ type: 'text', text: 'Guide' }] },
      { type: 'text', text: ' ' },
      { type: 'image', src: 'img.png', alt: 'Shot' },
    ]);
  });

  it('keeps underscores inside words', () => {
    expect(parseInline('NETMAPPER_ENCRYPTION_KEY and snake_case_name')).toEqual([
      { type: 'text', text: 'NETMAPPER_ENCRYPTION_KEY and snake_case_name' },
    ]);
  });

  it('parses autolinks and escapes', () => {
    expect(parseInline('<https://example.com> \\*not em\\*')).toEqual([
      {
        type: 'link',
        href: 'https://example.com',
        children: [{ type: 'text', text: 'https://example.com' }],
      },
      { type: 'text', text: ' *not em*' },
    ]);
  });
});
