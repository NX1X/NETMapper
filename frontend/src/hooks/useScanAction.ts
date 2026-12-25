// The "Start Scan" next action for an empty state.
//
//   const scanAction = useStartScanAction();
//   <EmptyState ... action={scanAction} />
//
// Returns undefined (no button) when the user lacks scan:trigger, while a
// scan already runs, or when no ScanActionContext provider is present.

import { useContext } from 'react';
import { ScanActionContext } from '../contexts/scanActionContextValue';
import { usePermissions } from './usePermissions';
import type { EmptyStateAction } from '../components/EmptyState';

export function useStartScanAction(): EmptyStateAction | undefined {
  const scan = useContext(ScanActionContext);
  const { can } = usePermissions();
  if (!scan || scan.scanning || !can('scan:trigger')) return undefined;
  return { label: 'Start Scan', onClick: scan.startScan };
}
