// Heading anchors the way GitHub builds them, so a link to a heading in a
// guide works the same in the bundled docs and on github.com.

/** GitHub heading anchor: lower case, drop punctuation, spaces to hyphens. */
export function githubSlug(heading: string): string {
  return heading
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .replace(/\s/g, '-');
}

/**
 * Plain heading text from a markdown heading line: drops inline code
 * backticks, emphasis markers and link targets, as GitHub does before it
 * builds the anchor.
 */
export function headingText(markdownHeading: string): string {
  return markdownHeading
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/[`*]/g, '')
    .replace(/(^|\s)_+|_+(\s|$)/g, '$1$2');
}

/** Every heading anchor of a markdown file, outside code fences. */
export function headingSlugs(markdown: string): Set<string> {
  const slugs = new Set<string>();
  let inFence = false;
  for (const line of markdown.split('\n')) {
    if (line.startsWith('```')) inFence = !inFence;
    if (inFence) continue;
    const m = /^#{1,6}\s+(.+?)\s*#*\s*$/.exec(line);
    if (m) slugs.add(githubSlug(headingText(m[1])));
  }
  return slugs;
}
