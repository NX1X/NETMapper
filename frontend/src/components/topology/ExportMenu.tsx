// ExportMenu - "Export" dropdown button with three options:
//
//   1. Download SVG - serializes the react-flow <svg> element, inlines
//      computed styles, and triggers a browser download.
//
//   2. Download PNG - OMITTED (1.x backlog). PNG export requires either a
//      new npm dep (html-to-canvas / dom-to-image) or a non-trivial Canvas
//      serialisation path that cannot be built without those deps. The task
//      brief mandates "no new npm deps". The menu item is present but shows
//      a tooltip explaining the limitation so users understand why it is
//      not functional yet.
//
//   3. Copy Mermaid - emits a Mermaid graph TD; block to the clipboard.

import React, { useCallback, useState } from 'react';
import {
  Button,
  ListItemIcon,
  ListItemText,
  Menu,
  MenuItem,
  Tooltip,
} from '@mui/material';
import {
  ArrowDropDown as ArrowDropDownIcon,
  ContentCopy as CopyIcon,
  Download as DownloadIcon,
  ImageNotSupported as PngUnavailableIcon,
} from '@mui/icons-material';
import type { Edge, Node } from 'reactflow';

export interface ExportMenuProps {
  nodes: Node[];
  edges: Edge[];
}

// Inline computed styles into an SVG element so it renders correctly when
// opened outside of the page's CSS context.
function inlineSvgStyles(svgEl: SVGSVGElement): SVGSVGElement {
  const clone = svgEl.cloneNode(true) as SVGSVGElement;
  const allEls = clone.querySelectorAll<SVGElement>('*');
  const originalEls = svgEl.querySelectorAll<SVGElement>('*');

  originalEls.forEach((orig, i) => {
    const target = allEls[i];
    if (!target) return;
    const computed = window.getComputedStyle(orig);
    // Only inline the most important visual properties to keep file size sane.
    const INLINE_PROPS = [
      'fill', 'stroke', 'stroke-width', 'stroke-dasharray',
      'font-size', 'font-family', 'font-weight',
      'opacity', 'display',
    ];
    INLINE_PROPS.forEach((prop) => {
      const v = computed.getPropertyValue(prop);
      if (v) target.style.setProperty(prop, v);
    });
  });

  return clone;
}

// Find the react-flow SVG element in the DOM.
function getReactFlowSvg(): SVGSVGElement | null {
  return document.querySelector<SVGSVGElement>('.react-flow__renderer svg') ??
    document.querySelector<SVGSVGElement>('.react-flow svg');
}

// Build a Mermaid graph TD block from the current nodes + edges.
function buildMermaidText(nodes: Node[], edges: Edge[]): string {
  const lines: string[] = ['graph TD;'];

  // Sanitise IDs (Mermaid doesn't allow hyphens in bare ids without quotes).
  const sanitise = (id: string) => id.replace(/[^a-zA-Z0-9_]/g, '_');

  // Node labels
  nodes.forEach((n) => {
    const id = sanitise(n.id);
    // Use the label from data if present, otherwise use the node id.
    const label =
      (n.data as { label?: string })?.label ?? n.id;
    const escapedLabel = String(label).replace(/"/g, "'");
    lines.push(`  ${id}["${escapedLabel}"]`);
  });

  // Edges
  edges.forEach((e) => {
    const src = sanitise(e.source);
    const tgt = sanitise(e.target);
    const lbl = typeof e.label === 'string' && e.label ? ` |${e.label}|` : '';
    lines.push(`  ${src} ---${lbl} ${tgt}`);
  });

  return lines.join('\n');
}

export const ExportMenu: React.FC<ExportMenuProps> = ({ nodes, edges }) => {
  const [anchorEl, setAnchorEl] = useState<null | HTMLElement>(null);
  const [copiedMermaid, setCopiedMermaid] = useState(false);

  const open = Boolean(anchorEl);

  const handleOpenMenu = (e: React.MouseEvent<HTMLButtonElement>) => {
    setAnchorEl(e.currentTarget);
  };

  const handleClose = () => {
    setAnchorEl(null);
  };

  const handleDownloadSvg = useCallback(() => {
    handleClose();
    const svgEl = getReactFlowSvg();
    if (!svgEl) {
      window.alert('Could not locate the topology SVG. Ensure the canvas is visible.');
      return;
    }

    const inlined = inlineSvgStyles(svgEl);
    const serialiser = new XMLSerializer();
    const svgStr = serialiser.serializeToString(inlined);
    const blob = new Blob([svgStr], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);

    const ts = new Date().toISOString().slice(0, 19).replace(/[:.]/g, '-');
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `netmapper-topology-${ts}.svg`;
    anchor.style.display = 'none';
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    setTimeout(() => URL.revokeObjectURL(url), 100);
  }, []);

  const handleCopyMermaid = useCallback(() => {
    const text = buildMermaidText(nodes, edges);
    // Close the menu first, then write to clipboard so the menu doesn't
    // stay open during the async clipboard operation.
    handleClose();
    // Guard: clipboard API requires a secure context and may be absent in
    // test / embedded environments. Fall back silently if unavailable.
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(text).then(() => {
        setCopiedMermaid(true);
        setTimeout(() => setCopiedMermaid(false), 2000);
      });
    }
  }, [nodes, edges]);

  return (
    <>
      <Button
        variant="outlined"
        size="small"
        endIcon={<ArrowDropDownIcon />}
        onClick={handleOpenMenu}
        aria-label="export topology"
        aria-haspopup="true"
        aria-expanded={open ? 'true' : undefined}
      >
        Export
      </Button>

      <Menu
        anchorEl={anchorEl}
        open={open}
        onClose={handleClose}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }}
        transformOrigin={{ vertical: 'top', horizontal: 'right' }}
      >
        <MenuItem onClick={handleDownloadSvg}>
          <ListItemIcon><DownloadIcon fontSize="small" /></ListItemIcon>
          <ListItemText>Download SVG</ListItemText>
        </MenuItem>

        {/* PNG export is a 1.x backlog item - requires html-to-canvas or
            dom-to-image which would need to pass the security-auditor dep
            review before they can be added. */}
        <Tooltip
          title="PNG export requires an additional library (1.x backlog). Use SVG for now."
          placement="right"
        >
          <span>
            <MenuItem disabled>
              <ListItemIcon><PngUnavailableIcon fontSize="small" /></ListItemIcon>
              <ListItemText>Download PNG (1.x)</ListItemText>
            </MenuItem>
          </span>
        </Tooltip>

        <MenuItem onClick={handleCopyMermaid}>
          <ListItemIcon><CopyIcon fontSize="small" /></ListItemIcon>
          <ListItemText>
            {copiedMermaid ? 'Copied!' : 'Copy Mermaid'}
          </ListItemText>
        </MenuItem>
      </Menu>
    </>
  );
};
