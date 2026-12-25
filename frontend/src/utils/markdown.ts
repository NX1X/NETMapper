// Minimal markdown parser for the bundled guides (docs/**/*.md).
//
// No markdown library is a dependency, and the guides use a small subset:
// headings, paragraphs, lists, code fences, tables, block quotes, rules,
// links, images, inline code, bold and italic. This parser turns that
// subset into a plain block tree. components/MarkdownDoc.tsx renders the
// tree as React elements, so all text is escaped by React. Raw HTML in a
// guide is never interpreted: it shows as text. Nothing here builds HTML
// strings.

export type Block =
  | { type: 'heading'; level: number; text: string }
  | { type: 'paragraph'; text: string }
  | { type: 'code'; lang: string; text: string }
  | { type: 'list'; ordered: boolean; start: number; items: Block[][] }
  | { type: 'quote'; blocks: Block[] }
  | { type: 'table'; header: string[]; rows: string[][] }
  | { type: 'rule' };

export type Inline =
  | { type: 'text'; text: string }
  | { type: 'code'; text: string }
  | { type: 'strong'; children: Inline[] }
  | { type: 'em'; children: Inline[] }
  | { type: 'link'; href: string; children: Inline[] }
  | { type: 'image'; src: string; alt: string };

const FENCE_RE = /^\s{0,3}(```+|~~~+)\s*([\w+-]*)/;
const HEADING_RE = /^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/;
const RULE_RE = /^\s{0,3}([-*_])(\s*\1){2,}\s*$/;
const QUOTE_RE = /^\s{0,3}>\s?/;
const ITEM_RE = /^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$/;
const TABLE_SEP_RE = /^\s*\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?\s*$/;

function indentOf(line: string): number {
  const m = /^\s*/.exec(line.replace(/\t/g, '    '));
  return m ? m[0].length : 0;
}

function stripIndent(line: string, n: number): string {
  const expanded = line.replace(/\t/g, '    ');
  let i = 0;
  while (i < n && expanded[i] === ' ') i++;
  return expanded.slice(i);
}

function splitRow(line: string): string[] {
  let row = line.trim();
  if (row.startsWith('|')) row = row.slice(1);
  if (row.endsWith('|') && !row.endsWith('\\|')) row = row.slice(0, -1);
  const cells: string[] = [];
  let cell = '';
  let inCode = false;
  for (let i = 0; i < row.length; i++) {
    const ch = row[i];
    if (ch === '\\' && row[i + 1] === '|') {
      cell += '|';
      i++;
    } else if (ch === '`') {
      inCode = !inCode;
      cell += ch;
    } else if (ch === '|' && !inCode) {
      cells.push(cell.trim());
      cell = '';
    } else {
      cell += ch;
    }
  }
  cells.push(cell.trim());
  return cells;
}

function startsBlock(line: string, next: string | undefined): boolean {
  return (
    FENCE_RE.test(line) ||
    HEADING_RE.test(line) ||
    RULE_RE.test(line) ||
    QUOTE_RE.test(line) ||
    ITEM_RE.test(line) ||
    (line.includes('|') && next !== undefined && TABLE_SEP_RE.test(next))
  );
}

function parseLines(lines: string[]): Block[] {
  const blocks: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (line.trim() === '') {
      i++;
      continue;
    }

    const fence = FENCE_RE.exec(line);
    if (fence) {
      const marker = fence[1];
      const indent = indentOf(line);
      const body: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith(marker)) {
        body.push(stripIndent(lines[i], indent));
        i++;
      }
      i++; // closing fence
      blocks.push({ type: 'code', lang: fence[2], text: body.join('\n') });
      continue;
    }

    const heading = HEADING_RE.exec(line);
    if (heading) {
      blocks.push({ type: 'heading', level: heading[1].length, text: heading[2] });
      i++;
      continue;
    }

    if (RULE_RE.test(line)) {
      blocks.push({ type: 'rule' });
      i++;
      continue;
    }

    if (QUOTE_RE.test(line)) {
      const body: string[] = [];
      while (i < lines.length && lines[i].trim() !== '' && QUOTE_RE.test(lines[i])) {
        body.push(lines[i].replace(QUOTE_RE, ''));
        i++;
      }
      blocks.push({ type: 'quote', blocks: parseLines(body) });
      continue;
    }

    if (line.includes('|') && i + 1 < lines.length && TABLE_SEP_RE.test(lines[i + 1])) {
      const header = splitRow(line);
      const rows: string[][] = [];
      i += 2;
      while (i < lines.length && lines[i].trim() !== '' && lines[i].includes('|')) {
        rows.push(splitRow(lines[i]));
        i++;
      }
      blocks.push({ type: 'table', header, rows });
      continue;
    }

    const item = ITEM_RE.exec(line);
    if (item) {
      const baseIndent = item[1].length;
      const ordered = /\d/.test(item[2]);
      const start = ordered ? parseInt(item[2], 10) : 1;
      const items: Block[][] = [];
      while (i < lines.length) {
        const m = ITEM_RE.exec(lines[i]);
        if (!m || m[1].length !== baseIndent || /\d/.test(m[2]) !== ordered) break;
        const contentIndent = baseIndent + m[2].length + 1;
        const body: string[] = [m[3]];
        i++;
        while (i < lines.length) {
          const l = lines[i];
          if (l.trim() === '') {
            // A blank line ends the item unless indented content follows.
            const next = lines[i + 1];
            if (next !== undefined && next.trim() !== '' && indentOf(next) >= contentIndent) {
              body.push('');
              i++;
              continue;
            }
            break;
          }
          if (indentOf(l) >= contentIndent || (indentOf(l) > baseIndent && ITEM_RE.test(l))) {
            body.push(stripIndent(l, Math.min(contentIndent, indentOf(l))));
            i++;
            continue;
          }
          // Lazy continuation of the item's paragraph.
          if (!startsBlock(l, lines[i + 1]) && body[body.length - 1].trim() !== '') {
            body.push(l.trim());
            i++;
            continue;
          }
          break;
        }
        items.push(parseLines(body));
        // Blank lines between items of one list.
        let j = i;
        while (j < lines.length && lines[j].trim() === '') j++;
        const nextItem = j < lines.length ? ITEM_RE.exec(lines[j]) : null;
        if (nextItem && nextItem[1].length === baseIndent && /\d/.test(nextItem[2]) === ordered) {
          i = j;
        } else {
          break;
        }
      }
      blocks.push({ type: 'list', ordered, start, items });
      continue;
    }

    // Paragraph: lines up to a blank line or the start of another block.
    const text: string[] = [line.trim()];
    i++;
    while (i < lines.length && lines[i].trim() !== '' && !startsBlock(lines[i], lines[i + 1])) {
      text.push(lines[i].trim());
      i++;
    }
    blocks.push({ type: 'paragraph', text: text.join(' ') });
  }
  return blocks;
}

/** Parse a markdown document into blocks. HTML comments are dropped. */
export function parseMarkdown(source: string): Block[] {
  const withoutComments = source.replace(/\r\n?/g, '\n').replace(/<!--[\s\S]*?-->/g, '');
  return parseLines(withoutComments.split('\n'));
}

function findClosing(text: string, from: number, open: string, close: string): number {
  let depth = 0;
  for (let i = from; i < text.length; i++) {
    if (text[i] === '\\') {
      i++;
      continue;
    }
    if (text[i] === open) depth++;
    else if (text[i] === close) {
      if (depth === 0) return i;
      depth--;
    }
  }
  return -1;
}

/** Parse the inline content of a heading, paragraph or table cell. */
export function parseInline(text: string): Inline[] {
  const out: Inline[] = [];
  let buf = '';
  const flush = () => {
    if (buf) out.push({ type: 'text', text: buf });
    buf = '';
  };

  let i = 0;
  while (i < text.length) {
    const ch = text[i];

    if (ch === '\\' && i + 1 < text.length && /[\\`*_{}[\]()#+\-.!|<>]/.test(text[i + 1])) {
      buf += text[i + 1];
      i += 2;
      continue;
    }

    if (ch === '`') {
      let run = 1;
      while (text[i + run] === '`') run++;
      const marker = '`'.repeat(run);
      const end = text.indexOf(marker, i + run);
      if (end !== -1) {
        flush();
        out.push({ type: 'code', text: text.slice(i + run, end).trim() });
        i = end + run;
        continue;
      }
      buf += marker;
      i += run;
      continue;
    }

    const isImage = ch === '!' && text[i + 1] === '[';
    if (ch === '[' || isImage) {
      const open = isImage ? i + 1 : i;
      const closeBracket = findClosing(text, open + 1, '[', ']');
      if (closeBracket !== -1 && text[closeBracket + 1] === '(') {
        const closeParen = findClosing(text, closeBracket + 2, '(', ')');
        if (closeParen !== -1) {
          const label = text.slice(open + 1, closeBracket);
          const target = text
            .slice(closeBracket + 2, closeParen)
            .trim()
            .replace(/\s+"[^"]*"$/, '')
            .replace(/^<(.*)>$/, '$1');
          flush();
          if (isImage) out.push({ type: 'image', src: target, alt: label });
          else out.push({ type: 'link', href: target, children: parseInline(label) });
          i = closeParen + 1;
          continue;
        }
      }
    }

    if (ch === '<') {
      const auto = /^<(https?:\/\/[^\s<>]+|mailto:[^\s<>]+)>/.exec(text.slice(i));
      if (auto) {
        flush();
        out.push({ type: 'link', href: auto[1], children: [{ type: 'text', text: auto[1] }] });
        i += auto[0].length;
        continue;
      }
    }

    if ((ch === '*' || ch === '_') && text[i + 1] === ch) {
      const marker = ch + ch;
      const end = text.indexOf(marker, i + 2);
      const wordStart = ch === '*' || i === 0 || /[\s(]/.test(text[i - 1]);
      if (end > i + 2 && wordStart) {
        flush();
        out.push({ type: 'strong', children: parseInline(text.slice(i + 2, end)) });
        i = end + 2;
        continue;
      }
    }

    if (ch === '*' || ch === '_') {
      const wordStart = i === 0 || /[\s(["']/.test(text[i - 1]);
      const end = text.indexOf(ch, i + 1);
      const wordEnd = end !== -1 && (end + 1 >= text.length || /[\s).,;:!?"'\]]/.test(text[end + 1]));
      if (wordStart && end > i + 1 && wordEnd && text[i + 1] !== ' ') {
        flush();
        out.push({ type: 'em', children: parseInline(text.slice(i + 1, end)) });
        i = end + 1;
        continue;
      }
    }

    buf += ch;
    i++;
  }
  flush();
  return out;
}
