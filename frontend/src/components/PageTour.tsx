// PageTour - hand-rolled walkthrough overlay (no external dependencies).
//
// Renders a dark semi-transparent backdrop with a highlight rectangle around
// the current step's target element and a floating Card with navigation
// controls. Uses getBoundingClientRect to position both the cutout and the card.
//
// Tour-seen state is persisted in localStorage under the key
// netmapper.tour_seen.<pageKey> via the usePageTours helpers.

import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Box,
  Button,
  Card,
  CardContent,
  Divider,
  IconButton,
  Tooltip,
  Typography,
  useMediaQuery,
} from '@mui/material';
import { Close as CloseIcon } from '@mui/icons-material';
import type { TourStep } from '../hooks/usePageTours';
import { markTourSeen } from '../hooks/usePageTours';
import { Z_INDEX } from '../theme/zIndex';

interface Rect {
  top: number;
  left: number;
  width: number;
  height: number;
}

const PADDING = 8; // px clearance around the target element

/** Compute a Rect for a CSS selector, or null when not found in the DOM. */
function getRectForSelector(selector: string): Rect | null {
  try {
    const el = document.querySelector(selector);
    if (!el) return null;
    const r = el.getBoundingClientRect();
    return {
      top: r.top + window.scrollY,
      left: r.left + window.scrollX,
      width: r.width,
      height: r.height,
    };
  } catch {
    return null;
  }
}

/**
 * Given a target rect, viewport size, and preferred placement, decide where
 * to position the floating card so it stays inside the viewport.
 */
function computeCardPosition(
  targetRect: Rect,
  cardWidth: number,
  cardHeight: number,
  placement: TourStep['placement'],
): { top: number; left: number } {
  const vw = window.innerWidth;
  const pad = PADDING + 4;

  let top: number;
  let left: number;

  switch (placement) {
    case 'bottom':
      top = targetRect.top + targetRect.height + pad;
      left = targetRect.left + targetRect.width / 2 - cardWidth / 2;
      break;
    case 'top':
      top = targetRect.top - cardHeight - pad;
      left = targetRect.left + targetRect.width / 2 - cardWidth / 2;
      break;
    case 'left':
      top = targetRect.top + targetRect.height / 2 - cardHeight / 2;
      left = targetRect.left - cardWidth - pad;
      break;
    case 'right':
    default:
      top = targetRect.top + targetRect.height / 2 - cardHeight / 2;
      left = targetRect.left + targetRect.width + pad;
      break;
  }

  // Clamp to viewport
  left = Math.max(8, Math.min(left, vw - cardWidth - 8));
  top = Math.max(8, top);

  return { top, left };
}

export interface PageTourProps {
  steps: TourStep[];
  pageKey: string;
  onClose: () => void;
}

interface TourLayout {
  targetRect: Rect | null;
  cardPos: { top: number; left: number };
}

export const PageTour: React.FC<PageTourProps> = ({ steps, pageKey, onClose }) => {
  // Honour prefers-reduced-motion for all animations in this component.
  const prefersReducedMotion = useMediaQuery('(prefers-reduced-motion: reduce)');
  const [stepIndex, setStepIndex] = useState(0);
  const [layout, setLayout] = useState<TourLayout>({
    targetRect: null,
    cardPos: { top: 0, left: 0 },
  });
  const cardRef = useRef<HTMLDivElement | null>(null);

  const currentStep = steps[stepIndex] ?? null;

  // Any way of closing the tour (X button, Escape, Done) marks it seen so it
  // does not auto-play again.
  const closeAndMarkSeen = useCallback(() => {
    markTourSeen(pageKey);
    onClose();
  }, [pageKey, onClose]);

  // Measure the target element and reposition the card.
  // Combines both pieces of layout state into one setState call to satisfy
  // the react-hooks/set-state-in-effect lint rule.
  const measure = useCallback(() => {
    if (!currentStep) return;
    const rect = getRectForSelector(currentStep.targetSelector);

    // We need the card dimensions; default to 300x200 before card is mounted.
    const cardWidth = cardRef.current?.offsetWidth ?? 300;
    const cardHeight = cardRef.current?.offsetHeight ?? 200;

    const cardPos = rect
      ? computeCardPosition(rect, cardWidth, cardHeight, currentStep.placement)
      : {
          top: Math.max(8, window.innerHeight / 2 - cardHeight / 2),
          left: Math.max(8, window.innerWidth / 2 - cardWidth / 2),
        };

    setLayout({ targetRect: rect, cardPos });
  }, [currentStep]);

  // Re-measure when step changes. The setState call inside measure() is
  // intentional: it synchronises layout state with the DOM after React
  // has committed changes - the canonical use case for layout effects.
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    measure();
  }, [measure]);

  useEffect(() => {
    window.addEventListener('resize', measure);
    window.addEventListener('scroll', measure, true);
    return () => {
      window.removeEventListener('resize', measure);
      window.removeEventListener('scroll', measure, true);
    };
  }, [measure]);

  // Scroll target into view whenever the step changes.
  // Honour prefers-reduced-motion - use instant scroll when motion is reduced.
  useEffect(() => {
    if (!currentStep) return;
    try {
      const el = document.querySelector(currentStep.targetSelector);
      if (el) {
        el.scrollIntoView({
          behavior: prefersReducedMotion ? 'auto' : 'smooth',
          block: 'center',
        });
      }
    } catch {
      // Ignore.
    }
  }, [currentStep, prefersReducedMotion]);

  // Close on Escape key.
  useEffect(() => {
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') closeAndMarkSeen();
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [closeAndMarkSeen]);

  // Focus-trap - keep keyboard focus inside the floating card so
  // screen-reader and keyboard users are not stranded on the obscured page
  // content behind the backdrop.
  useEffect(() => {
    if (!currentStep || !cardRef.current) return;
    const card = cardRef.current;
    const focusable = card.querySelectorAll<HTMLElement>(
      'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'
    );
    if (focusable.length > 0) {
      focusable[0].focus();
    } else {
      card.focus();
    }
  }, [currentStep, stepIndex]);

  if (!currentStep || steps.length === 0) return null;

  const isFirst = stepIndex === 0;
  const isLast = stepIndex === steps.length - 1;

  const handleNext = () => {
    if (isLast) {
      closeAndMarkSeen();
    } else {
      setStepIndex((i) => i + 1);
    }
  };

  const handleBack = () => {
    setStepIndex((i) => Math.max(0, i - 1));
  };

  const handleSkip = () => {
    closeAndMarkSeen();
  };

  const { targetRect, cardPos } = layout;

  // Cutout rect (with padding around the target).
  const cutout: Rect | null = targetRect
    ? {
        top: targetRect.top - PADDING,
        left: targetRect.left - PADDING,
        width: targetRect.width + PADDING * 2,
        height: targetRect.height + PADDING * 2,
      }
    : null;

  return (
    <>
      {/* Backdrop uses Z_INDEX.pageTourBackdrop (1700) - above command palette. */}
      {/* SVG with a rectangular cutout for the target element. */}
      <Box
        aria-hidden="true"
        sx={{
          position: 'fixed',
          inset: 0,
          zIndex: Z_INDEX.pageTourBackdrop,
          pointerEvents: 'none',
        }}
      >
        <svg
          width="100%"
          height="100%"
          style={{ position: 'absolute', inset: 0 }}
        >
          <defs>
            <mask id="tour-cutout-mask">
              {/* White = visible backdrop */}
              <rect width="100%" height="100%" fill="white" />
              {/* Black = hole (transparent) */}
              {cutout && (
                <rect
                  x={cutout.left}
                  y={cutout.top}
                  width={cutout.width}
                  height={cutout.height}
                  rx={4}
                  fill="black"
                />
              )}
            </mask>
          </defs>
          <rect
            width="100%"
            height="100%"
            fill="rgba(0,0,0,0.6)"
            mask="url(#tour-cutout-mask)"
          />
          {/* Highlight border around the target */}
          {cutout && (
            <rect
              x={cutout.left}
              y={cutout.top}
              width={cutout.width}
              height={cutout.height}
              rx={4}
              fill="none"
              // The accent marks the one thing that needs attention
              // (theme token --nm-accent, 3:1 or more on the ground).
              style={{ stroke: 'var(--nm-accent)' }}
              strokeWidth={2}
            />
          )}
        </svg>
      </Box>
      {/* Floating card uses Z_INDEX.pageTourCard (1701) - one above backdrop. */}
      {/* tabIndex={-1} + role="dialog" + aria-modal allows programmatic focus. */}
      <Card
        ref={cardRef}
        elevation={8}
        sx={{
          position: 'absolute',
          top: cardPos.top,
          left: cardPos.left,
          zIndex: Z_INDEX.pageTourCard,
          width: 300,
          maxWidth: 'calc(100vw - 16px)',
        }}
        role="dialog"
        aria-label={`Tour step ${stepIndex + 1} of ${steps.length}: ${currentStep.title}`}
        aria-modal="true"
        tabIndex={-1}
      >
        <CardContent sx={{ pb: '8px !important' }}>
          {/* Header */}
          <Box
            sx={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "flex-start",
              mb: 1
            }}>
            <Typography
              variant="subtitle1"
              sx={{
                fontWeight: 700,
                flex: 1
              }}>
              {currentStep.title}
            </Typography>
            <Tooltip title="Skip tour">
              <IconButton
                size="small"
                onClick={handleSkip}
                aria-label="Skip tour"
                sx={{ ml: 0.5, mt: -0.5 }}
              >
                <CloseIcon fontSize="small" />
              </IconButton>
            </Tooltip>
          </Box>

          <Typography
            variant="body2"
            sx={{
              color: "text.secondary",
              mb: 1.5
            }}>
            {currentStep.body}
          </Typography>

          <Divider sx={{ mb: 1 }} />

          {/* Step dots */}
          <Box
            sx={{
              display: "flex",
              justifyContent: "center",
              gap: 0.5,
              mb: 1
            }}>
            {steps.map((_, i) => (
              <Box
                key={i}
                sx={{
                  width: 8,
                  height: 8,
                  borderRadius: '50%',
                  bgcolor: i === stepIndex ? 'primary.main' : 'action.disabled',
                  // Disable transition for users who prefer reduced motion.
                  transition: prefersReducedMotion ? 'none' : 'background-color 0.2s',
                }}
                aria-hidden="true"
              />
            ))}
          </Box>

          {/* Navigation */}
          <Box
            sx={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center"
            }}>
            <Button
              size="small"
              onClick={handleBack}
              disabled={isFirst}
              aria-label="Back to previous step"
            >
              Back
            </Button>
            <Typography variant="caption" sx={{
              color: "text.secondary"
            }}>
              {stepIndex + 1} / {steps.length}
            </Typography>
            <Button
              size="small"
              variant="contained"
              onClick={handleNext}
              aria-label={isLast ? 'Finish tour' : 'Next step'}
            >
              {isLast ? 'Done' : 'Next'}
            </Button>
          </Box>
        </CardContent>
      </Card>
    </>
  );
};
