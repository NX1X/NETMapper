// PrintOnly - renders its children only while the browser prints.

import React from 'react';
import { usePrintMode } from '../../hooks/usePrintMode';
import { PRINT_ONLY_CLASS } from './printUtils';

export const PrintOnly: React.FC<{ children: React.ReactNode; 'data-testid'?: string }> = ({
  children,
  'data-testid': testId,
}) => {
  const printing = usePrintMode();
  if (!printing) return null;
  return (
    <div className={PRINT_ONLY_CLASS} data-testid={testId}>
      {children}
    </div>
  );
};
