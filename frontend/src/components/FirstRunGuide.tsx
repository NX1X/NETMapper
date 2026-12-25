// FirstRunGuide - the first-run guide dialog.
//
// One guided path after the first login: add a switch, run the first scan,
// look at Devices and Topology, set a schedule, and (optional) add an alert
// channel. It replaces the former Welcome dialog and first-run wizard; the
// Dashboard card (SetupStatusWidget) shows the same progress.
//
// Each step shows whether it is done or next, a short text, a link to the
// real page (a hash link, so it is a real link) and a link to its guide.
// Step data and wording live in firstRunSteps.tsx; state (open, dismissed,
// progress) lives in FirstRunGuideProvider.
//
// Field Notebook style: serif title (the theme's h4), a numbered list with
// hairline rules, no shadow other than the dialog's own. Colours come from
// the theme palette, so dark mode follows.
//
// Security note: no user-supplied content is rendered as HTML. All strings
// are static or from trusted config constants.

import React, { useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  LinearProgress,
  Link,
  Typography,
} from '@mui/material';
import CheckIcon from '@mui/icons-material/Check';
import { sampleAlertRulesApi } from '../services/api';
import { BrandMark } from './BrandMark';
import { WELCOME_GUIDE_LINKS } from '../data/page-help';
import type { FirstRunProgress, FirstRunStep, FirstRunStepAction } from './firstRunSteps';

export interface FirstRunGuideProps {
  open: boolean;
  onClose: () => void;
  steps: FirstRunStep[];
  progress: FirstRunProgress;
  dismissed: boolean;
  /** "Don't show again". */
  onDismiss: () => void;
  /** "Show on the Dashboard" (undo of onDismiss). */
  onRestore: () => void;
  /** Starts a scan; undefined when no scan can start now. */
  onStartScan?: () => void;
}

/** Marker in front of a step: a check when done, else the step number. */
const StepMarker: React.FC<{ index: number; step: FirstRunStep }> = ({ index, step }) => {
  const done = step.doable && step.done;
  return (
    <Box
      aria-hidden="true"
      sx={{
        flexShrink: 0,
        width: 32,
        height: 32,
        borderRadius: '50%',
        border: 1.5,
        borderStyle: step.doable ? 'solid' : 'dashed',
        borderColor: done ? 'success.main' : 'primary.main',
        color: done ? 'success.main' : 'primary.main',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        fontFamily: (theme) => theme.typography.h4.fontFamily,
        fontWeight: 600,
        fontSize: '1rem',
      }}
    >
      {done ? <CheckIcon sx={{ fontSize: 18 }} /> : index + 1}
    </Box>
  );
};

/** "Done", "Next" or "Optional" next to the step title. */
const StepState: React.FC<{ step: FirstRunStep; isNext: boolean }> = ({ step, isNext }) => {
  if (!step.doable) return null;
  let text: string | null = null;
  let color = 'text.secondary';
  if (step.done) {
    text = 'Done';
    color = 'success.main';
  } else if (isNext) {
    text = 'Next';
    color = 'primary.main';
  } else if (step.optional) {
    text = 'Optional';
  }
  if (!text) return null;
  return (
    <Typography
      component="span"
      variant="overline"
      sx={{ color, ml: 1, lineHeight: 1 }}
      data-testid={`guide-step-state-${step.id}`}
    >
      {text}
    </Typography>
  );
};

export const FirstRunGuide: React.FC<FirstRunGuideProps> = ({
  open,
  onClose,
  steps,
  progress,
  dismissed,
  onDismiss,
  onRestore,
  onStartScan,
}) => {
  const [rulesState, setRulesState] = useState<'idle' | 'busy' | 'done' | 'error'>('idle');
  const [rulesMessage, setRulesMessage] = useState('');

  const addStarterRules = async () => {
    setRulesState('busy');
    try {
      const { created, skipped } = await sampleAlertRulesApi.createStarters();
      setRulesState('done');
      setRulesMessage(
        created > 0
          ? `Added ${created} starter rule${created === 1 ? '' : 's'}.`
          : `The starter rules exist already (${skipped}).`,
      );
    } catch (err) {
      setRulesState('error');
      setRulesMessage(err instanceof Error ? err.message : 'Could not add the starter rules.');
    }
  };

  const renderAction = (action: FirstRunStepAction) => {
    switch (action.kind) {
      case 'link':
        // A real link to the hash route; closing the dialog lets the page show.
        return (
          <Button
            key={action.label}
            variant="outlined"
            size="small"
            href={`#/${action.page}`}
            onClick={onClose}
          >
            {action.label}
          </Button>
        );
      case 'scan':
        if (!onStartScan) return null;
        return (
          <Button
            key={action.label}
            variant="contained"
            size="small"
            onClick={() => {
              onStartScan();
              onClose();
            }}
          >
            {action.label}
          </Button>
        );
      case 'starter-rules':
        return (
          <Button
            key={action.label}
            variant="text"
            size="small"
            onClick={addStarterRules}
            disabled={rulesState === 'busy' || rulesState === 'done'}
          >
            {rulesState === 'busy' ? 'Adding...' : action.label}
          </Button>
        );
      default:
        return null;
    }
  };

  const percent = progress.total > 0 ? Math.round((progress.done / progress.total) * 100) : 0;

  return (
    <Dialog
      open={open}
      onClose={onClose}
      maxWidth="sm"
      fullWidth
      aria-labelledby="first-run-guide-title"
      aria-describedby="first-run-guide-progress"
    >
      <DialogTitle
        id="first-run-guide-title"
        component="div"
        sx={{ display: 'flex', alignItems: 'center', gap: 1.5, pt: 3, pb: 1 }}
      >
        <BrandMark size={32} />
        {/* h4 is the theme's serif title style, in navy (light navy in dark
            mode). Slightly smaller than a page title, as it sits in a dialog. */}
        <Typography variant="h4" component="h2" sx={{ fontSize: '1.625rem' }}>
          Welcome to NETMapper
        </Typography>
      </DialogTitle>
      <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
        <Box>
          <Typography variant="body1" sx={{ mb: 0.5 }}>
            NETMapper discovers switches, builds a live topology, and watches for
            changes. This guide walks you through the first steps.
          </Typography>
          <Typography
            id="first-run-guide-progress"
            variant="body2"
            sx={{ color: 'text.secondary', mb: 1 }}
          >
            {progress.total > 0
              ? `${progress.done} of ${progress.total} steps done.`
              : 'Where to look first:'}
            {progress.next ? ` Next: ${progress.next.title}.` : ''}
          </Typography>
          {progress.total > 0 && (
            <LinearProgress
              variant="determinate"
              value={percent}
              aria-label="First-run guide progress"
              sx={{ height: 6, borderRadius: 3 }}
            />
          )}
        </Box>

        <Box component="ol" sx={{ listStyle: 'none', m: 0, p: 0 }}>
          {steps.map((step, i) => (
            <Box
              component="li"
              key={step.id}
              data-testid={`guide-step-${step.id}`}
              aria-current={progress.next?.id === step.id ? 'step' : undefined}
              sx={{ display: 'flex', gap: 2, py: 2, borderTop: 1, borderColor: 'divider' }}
            >
              <StepMarker index={i} step={step} />
              <Box sx={{ minWidth: 0 }}>
                <Typography variant="subtitle1" component="h3" sx={{ mb: 0.5 }}>
                  {step.title}
                  <StepState step={step} isNext={progress.next?.id === step.id} />
                </Typography>
                <Typography variant="body2" sx={{ color: 'text.secondary' }}>
                  {step.body}
                </Typography>
                <Box
                  sx={{ mt: 1.25, display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 1.5 }}
                >
                  {step.actions.map(renderAction)}
                  <Link
                    href={step.guide.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    variant="body2"
                    underline="always"
                  >
                    {step.guide.label}
                  </Link>
                </Box>
                {step.id === 'alerts' && rulesMessage && (
                  <Alert
                    severity={rulesState === 'error' ? 'error' : 'success'}
                    sx={{ mt: 1 }}
                    role="status"
                  >
                    {rulesMessage}
                  </Alert>
                )}
              </Box>
            </Box>
          ))}
        </Box>
      </DialogContent>
      <DialogActions
        sx={{ justifyContent: 'space-between', px: 3, py: 2, borderTop: 1, borderColor: 'divider' }}
      >
        <Link
          href={WELCOME_GUIDE_LINKS.documentation.url}
          target="_blank"
          rel="noopener noreferrer"
          variant="body2"
          underline="hover"
        >
          {WELCOME_GUIDE_LINKS.documentation.label}
        </Link>
        <Box sx={{ display: 'flex', gap: 1 }}>
          <Button onClick={onClose} color="inherit">
            Close
          </Button>
          {dismissed ? (
            <Button onClick={onRestore} variant="outlined">
              Show on the Dashboard
            </Button>
          ) : (
            <Button
              onClick={() => {
                onDismiss();
                onClose();
              }}
              variant="contained"
            >
              Don&apos;t show again
            </Button>
          )}
        </Box>
      </DialogActions>
    </Dialog>
  );
};
