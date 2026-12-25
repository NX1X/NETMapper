// PrintFooter - the last line of every printout:
// "NETMapper <version>, printed <date>", and the organisation name if set.
// Layout renders it once below the page; it shows only on paper.

import React from 'react';
import { useOrganization } from '../../hooks/useOrganization';
import { PrintOnly } from './PrintOnly';
import { printFooterText } from './printUtils';

export const PrintFooter: React.FC = () => {
  const { profile } = useOrganization();
  return (
    <PrintOnly data-testid="print-footer">
      <p className="nm-print-footer">{printFooterText(profile?.name)}</p>
    </PrintOnly>
  );
};
