// MarkdownDoc - renders a bundled guide (utils/markdown.ts block tree) as
// React elements. React escapes every text node, and raw HTML in a guide
// shows as text: no dangerouslySetInnerHTML anywhere.
//
// Links go through `resolveLink` (utils/docLinks.ts): in-app guide links
// stay in this tab, other links open in a new tab, and unsafe links render
// as plain text. Heading ids follow GitHub, so "#anchor" links match.

import React, { useMemo } from 'react';
import { Box, Link, Typography } from '@mui/material';
import { parseInline, parseMarkdown, type Block, type Inline } from '../utils/markdown';
import { githubSlug, headingText } from '../utils/githubSlug';
import type { ResolvedLink } from '../utils/docLinks';

interface MarkdownDocProps {
  source: string;
  resolveLink: (href: string) => ResolvedLink;
  resolveImage: (src: string) => string | null;
}

interface RenderContext {
  resolveLink: (href: string) => ResolvedLink;
  resolveImage: (src: string) => string | null;
  slugCounts: Map<string, number>;
}

function inlineText(nodes: Inline[]): string {
  return nodes
    .map((n) => {
      if (n.type === 'text' || n.type === 'code') return n.text;
      if (n.type === 'image') return n.alt;
      return inlineText(n.children);
    })
    .join('');
}

function renderInline(nodes: Inline[], ctx: RenderContext, keyPrefix = 'i'): React.ReactNode[] {
  return nodes.map((node, idx) => {
    const key = `${keyPrefix}-${idx}`;
    switch (node.type) {
      case 'text':
        return <React.Fragment key={key}>{node.text}</React.Fragment>;
      case 'code':
        return (
          <Box
            key={key}
            component="code"
            sx={{
              typography: 'mono',
              fontSize: '0.875em',
              px: 0.5,
              borderRadius: 0.5,
              bgcolor: 'action.hover',
            }}
          >
            {node.text}
          </Box>
        );
      case 'strong':
        return <strong key={key}>{renderInline(node.children, ctx, key)}</strong>;
      case 'em':
        return <em key={key}>{renderInline(node.children, ctx, key)}</em>;
      case 'image': {
        const src = ctx.resolveImage(node.src);
        if (!src) return <React.Fragment key={key}>{node.alt}</React.Fragment>;
        return (
          <Box
            key={key}
            component="img"
            src={src}
            alt={node.alt}
            loading="lazy"
            sx={{ maxWidth: '100%', height: 'auto', display: 'block', my: 1 }}
          />
        );
      }
      case 'link': {
        const resolved = ctx.resolveLink(node.href);
        const children = renderInline(node.children, ctx, key);
        if (resolved.kind === 'none') return <React.Fragment key={key}>{children}</React.Fragment>;
        if (resolved.kind === 'internal') {
          return (
            <Link key={key} href={resolved.href}>
              {children}
            </Link>
          );
        }
        return (
          <Link key={key} href={resolved.href} target="_blank" rel="noopener noreferrer">
            {children}
          </Link>
        );
      }
      default:
        return null;
    }
  });
}

function headingId(text: string, ctx: RenderContext): string {
  const base = githubSlug(headingText(text));
  const seen = ctx.slugCounts.get(base) ?? 0;
  ctx.slugCounts.set(base, seen + 1);
  return seen === 0 ? base : `${base}-${seen}`;
}

const HEADING_VARIANT = ['h4', 'h5', 'h6', 'subtitle1', 'subtitle1', 'subtitle2'] as const;

function renderBlocks(blocks: Block[], ctx: RenderContext, tight = false, keyPrefix = 'b'): React.ReactNode[] {
  return blocks.map((block, idx) => {
    const key = `${keyPrefix}-${idx}`;
    switch (block.type) {
      case 'heading': {
        const inline = parseInline(block.text);
        const id = headingId(inlineText(inline), ctx);
        const level = Math.min(Math.max(block.level, 1), 6);
        return (
          <Typography
            key={key}
            id={id}
            variant={HEADING_VARIANT[level - 1]}
            component={`h${level}` as 'h1'}
            sx={{ mt: level === 1 ? 0 : 3, mb: 1, scrollMarginTop: 80, fontWeight: 600 }}
          >
            {renderInline(inline, ctx, key)}
          </Typography>
        );
      }
      case 'paragraph':
        return tight ? (
          <React.Fragment key={key}>{renderInline(parseInline(block.text), ctx, key)}</React.Fragment>
        ) : (
          <Typography key={key} variant="body1" component="p" sx={{ mb: 1.5 }}>
            {renderInline(parseInline(block.text), ctx, key)}
          </Typography>
        );
      case 'code':
        return (
          <Box
            key={key}
            component="pre"
            sx={{
              typography: 'mono',
              fontSize: '0.85rem',
              p: 1.5,
              mb: 1.5,
              overflowX: 'auto',
              borderRadius: 1,
              border: 1,
              borderColor: 'divider',
              bgcolor: 'action.hover',
            }}
          >
            <code>{block.text}</code>
          </Box>
        );
      case 'list': {
        const isTight = block.items.every((item) => item.filter((b) => b.type === 'paragraph').length <= 1);
        return (
          <Box
            key={key}
            component={block.ordered ? 'ol' : 'ul'}
            start={block.ordered && block.start !== 1 ? block.start : undefined}
            sx={{ pl: 3, mt: 0, mb: 1.5, typography: 'body1' }}
          >
            {block.items.map((item, itemIdx) => (
              <Box component="li" key={`${key}-${itemIdx}`} sx={{ mb: 0.5 }}>
                {renderBlocks(item, ctx, isTight, `${key}-${itemIdx}`)}
              </Box>
            ))}
          </Box>
        );
      }
      case 'quote':
        return (
          <Box
            key={key}
            component="blockquote"
            sx={{ m: 0, mb: 1.5, pl: 2, borderLeft: 3, borderColor: 'divider', color: 'text.secondary' }}
          >
            {renderBlocks(block.blocks, ctx, false, key)}
          </Box>
        );
      case 'table':
        return (
          <Box key={key} sx={{ overflowX: 'auto', mb: 1.5 }}>
            <Box
              component="table"
              sx={{
                borderCollapse: 'collapse',
                typography: 'body2',
                '& th, & td': {
                  border: 1,
                  borderColor: 'divider',
                  px: 1,
                  py: 0.5,
                  textAlign: 'left',
                  verticalAlign: 'top',
                },
                '& th': { fontWeight: 600 },
              }}
            >
              <thead>
                <tr>
                  {block.header.map((cell, c) => (
                    <th key={c} scope="col">
                      {renderInline(parseInline(cell), ctx, `${key}-h${c}`)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {block.rows.map((row, r) => (
                  <tr key={r}>
                    {row.map((cell, c) => (
                      <td key={c}>{renderInline(parseInline(cell), ctx, `${key}-${r}-${c}`)}</td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </Box>
          </Box>
        );
      case 'rule':
        return <Box key={key} component="hr" sx={{ border: 0, borderTop: 1, borderColor: 'divider', my: 2 }} />;
      default:
        return null;
    }
  });
}

export const MarkdownDoc: React.FC<MarkdownDocProps> = ({ source, resolveLink, resolveImage }) => {
  const blocks = useMemo(() => parseMarkdown(source), [source]);
  const ctx: RenderContext = { resolveLink, resolveImage, slugCounts: new Map() };
  return <Box data-testid="markdown-doc">{renderBlocks(blocks, ctx)}</Box>;
};

export default MarkdownDoc;
