// RecommendationCodeBlock
//
// Pure presentational component that renders a ```recommendation code block
// with a distinct accent border, a copy-to-clipboard button, and a
// "Suggested - not auto-executed" safety caption.
//
// Usage in markdown renderers:
//   <ReactMarkdown
//     components={{
//       code({ className, children, ...rest }) {
//         if (className === 'language-recommendation') {
//           return <RecommendationCodeBlock code={String(children)} />;
//         }
//         return <code className={className} {...rest}>{children}</code>;
//       },
//     }}
//   />
//
// Safe-mode guarantee: this component is 100% presentational - it never
// executes the code it receives. The caption "Suggested - not auto-executed"
// is always visible. Nothing in here touches eval or spawns side-effects.

import React, { useState } from 'react';
import {
  Box,
  IconButton,
  Tooltip,
  Typography,
} from '@mui/material';
import { ContentCopy as CopyIcon, CheckCircle as CheckIcon } from '@mui/icons-material';

interface RecommendationCodeBlockProps {
  /** Raw command / configuration text from the recommendation block. */
  code: string;
}

export const RecommendationCodeBlock: React.FC<RecommendationCodeBlockProps> = ({ code }) => {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // clipboard may be unavailable in some environments; silent fallback
    }
  };

  return (
    <Box
      data-testid="recommendation-block"
      sx={{
        border: '1px solid',
        borderColor: 'warning.main',
        borderRadius: 1,
        bgcolor: 'warning.50',
        my: 1,
        overflow: 'hidden',
      }}
    >
      {/* Header bar */}
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          px: 1.5,
          py: 0.5,
          bgcolor: 'warning.main',
          color: 'warning.contrastText'
        }}>
        <Typography
          variant="caption"
          data-testid="recommendation-caption"
          sx={{
            fontWeight: 600
          }}
        >
          Suggested - not auto-executed
        </Typography>
        <Tooltip title={copied ? 'Copied!' : 'Copy to clipboard'}>
          <IconButton
            size="small"
            onClick={handleCopy}
            aria-label="copy recommendation to clipboard"
            data-testid="recommendation-copy-btn"
            sx={{ color: 'warning.contrastText', p: 0.5 }}
          >
            {copied ? <CheckIcon fontSize="small" /> : <CopyIcon fontSize="small" />}
          </IconButton>
        </Tooltip>
      </Box>
      {/* Code body */}
      <Box
        component="pre"
        data-testid="recommendation-code"
        sx={{
          m: 0,
          p: 1.5,
          fontSize: '0.8125rem',
          fontFamily: 'monospace',
          whiteSpace: 'pre-wrap',
          wordBreak: 'break-word',
          overflowX: 'auto',
          bgcolor: 'transparent',
          color: 'text.primary',
        }}
      >
        <code>{code}</code>
      </Box>
    </Box>
  );
};
