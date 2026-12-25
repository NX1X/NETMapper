// FeatureHint - the "?" next to a page or feature title.
//
// The button opens a small card: two sentences on what the page or feature
// does, a link to its guide and a link to troubleshooting. All texts and
// links come from FEATURE_HINTS in data/page-help.ts. The guides open in
// the in-app guide viewer (pages/Docs.tsx), which shows the guides bundled
// with this version.
//
// Keyboard: the button has an accessible name ("About this page" unless the
// caller names the feature), Escape closes the card, and focus returns to
// the button (MUI Popover). Read-only, so every role sees it.

import React, { useId, useState } from 'react';
import { Box, IconButton, Link, Popover, Tooltip, Typography } from '@mui/material';
import { HelpOutlineOutlined as HelpIcon } from '@mui/icons-material';
import { FEATURE_HINTS, inAppDocHref, type FeatureHintKey } from '../data/page-help';

interface FeatureHintProps {
  /** Key of the hint in FEATURE_HINTS. */
  hint: FeatureHintKey;
  /** Accessible name of the button. Default "About this page". */
  label?: string;
}

export const FeatureHint: React.FC<FeatureHintProps> = ({ hint, label = 'About this page' }) => {
  const entry = FEATURE_HINTS[hint];
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const baseId = useId();
  const cardId = `${baseId}-card`;
  const titleId = `${baseId}-title`;
  const open = anchor !== null;
  const close = () => setAnchor(null);

  return (
    <>
      <Tooltip title={label}>
        <IconButton
          size="small"
          aria-label={label}
          aria-haspopup="dialog"
          aria-expanded={open}
          aria-controls={open ? cardId : undefined}
          onClick={(e) => setAnchor(e.currentTarget)}
          data-no-print="true"
          data-testid={`feature-hint-${hint}`}
          sx={{ color: 'primary.main' }}
        >
          <HelpIcon fontSize="small" />
        </IconButton>
      </Tooltip>
      <Popover
        open={open}
        anchorEl={anchor}
        onClose={close}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'left' }}
        transformOrigin={{ vertical: 'top', horizontal: 'left' }}
        slotProps={{
          paper: {
            id: cardId,
            role: 'dialog',
            'aria-labelledby': titleId,
            sx: { maxWidth: 380, p: 2, mt: 0.5 },
          },
        }}
      >
        <Typography id={titleId} variant="subtitle1" component="h2" sx={{ fontWeight: 600, mb: 1 }}>
          {entry.title}
        </Typography>
        <Typography variant="body2" sx={{ color: 'text.secondary', mb: 1.5 }}>
          {entry.text}
        </Typography>
        <Box sx={{ display: 'flex', flexWrap: 'wrap', columnGap: 2, rowGap: 1 }}>
          <Link
            href={inAppDocHref(entry.guide)}
            onClick={close}
            variant="body2"
            sx={{ fontWeight: 600 }}
          >
            Read the guide: {entry.guide.label}
          </Link>
          <Link
            href={inAppDocHref(entry.troubleshooting)}
            onClick={close}
            variant="body2"
            sx={{ color: 'text.secondary' }}
          >
            {entry.troubleshooting.label}
          </Link>
        </Box>
      </Popover>
    </>
  );
};

export default FeatureHint;
