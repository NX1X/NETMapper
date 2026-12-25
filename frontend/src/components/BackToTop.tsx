// BackToTop - a "back to top" button, fixed at the bottom right.
//
// It renders only after the window is scrolled down by more than
// SHOW_AFTER_PX, so it is out of the tab order until it is useful. The
// Sienna accessibility widget (index.html, docs/sienna.md) sits at the
// bottom left, so the two never overlap. Same behaviour as the website.
//
// On click it scrolls to the top (instantly when the user prefers reduced
// motion) and moves keyboard focus to the main landmark. The button itself
// disappears at the top, so focus must not be left on <body>.

import React from 'react';
import { Fab, useScrollTrigger } from '@mui/material';
import { KeyboardArrowUp as ArrowUpIcon } from '@mui/icons-material';
import { Z_INDEX } from '../theme/zIndex';

export const SHOW_AFTER_PX = 400;

export interface BackToTopProps {
  /** id of the element that takes focus after the scroll. */
  focusTargetId?: string;
}

function prefersReducedMotion(): boolean {
  return (
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches
  );
}

export const BackToTop: React.FC<BackToTopProps> = ({ focusTargetId = 'main' }) => {
  const visible = useScrollTrigger({ disableHysteresis: true, threshold: SHOW_AFTER_PX });

  if (!visible) return null;

  const handleClick = () => {
    window.scrollTo({ top: 0, behavior: prefersReducedMotion() ? 'auto' : 'smooth' });
    const target = document.getElementById(focusTargetId);
    if (target) {
      // Like the skip link: the landmark takes focus without joining the
      // tab order, and the next Tab goes to its first control.
      if (!target.hasAttribute('tabindex')) target.setAttribute('tabindex', '-1');
      target.focus({ preventScroll: true });
    }
  };

  return (
    <Fab
      color="primary"
      size="medium"
      aria-label="Back to top"
      title="Back to top"
      onClick={handleClick}
      data-no-print="true"
      sx={{
        position: 'fixed',
        right: 20,
        bottom: 20,
        // Above the page, below the drawer, dialogs and snackbars.
        zIndex: Z_INDEX.appBar,
        boxShadow: 'none',
      }}
    >
      <ArrowUpIcon />
    </Fab>
  );
};

export default BackToTop;
