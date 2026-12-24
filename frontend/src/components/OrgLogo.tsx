// OrgLogo - the organization's logo when one is set, else the NETMapper
// mark. The org `logo_url` has priority. If that image fails to load, the
// NETMapper mark shows instead.

import React, { useState } from 'react';
import { Box } from '@mui/material';
import type { SxProps, Theme } from '@mui/material';
import { BrandMark } from './BrandMark';

export interface OrgLogoProps {
  /** The org logo URL, from the organization profile. */
  logoUrl?: string | null;
  /** Alt text of the org logo image. */
  alt: string;
  /** Width and height in px. */
  size: number;
  /** Extra styles for the org logo image. */
  imgSx?: SxProps<Theme>;
  /** Extra styles for the NETMapper mark (for example its colour). */
  markSx?: SxProps<Theme>;
  'data-testid'?: string;
}

export const OrgLogo: React.FC<OrgLogoProps> = ({
  logoUrl,
  alt,
  size,
  imgSx,
  markSx,
  'data-testid': testId,
}) => {
  // Remember the URL that failed, so a new URL gets a fresh try.
  const [failedUrl, setFailedUrl] = useState<string | null>(null);
  if (logoUrl && logoUrl !== failedUrl) {
    return (
      <Box
        component="img"
        src={logoUrl}
        alt={alt}
        width={size}
        height={size}
        onError={() => setFailedUrl(logoUrl)}
        sx={imgSx}
        data-testid={testId}
      />
    );
  }
  return <BrandMark size={size} sx={markSx} data-testid={testId} />;
};

export default OrgLogo;
