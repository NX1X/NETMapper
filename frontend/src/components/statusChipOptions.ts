// Status-filter dropdown options for the "Filter by status" control.
//
// Kept in a non-component module so StatusChip.tsx can stay a
// components-only file (react-refresh/only-export-components).

import type { EntityStatus } from '../types';

/** Enum of chip filter options for the "Filter by status" dropdown. */
export const STATUS_FILTER_OPTIONS: Array<{
  value: 'all' | EntityStatus;
  label: string;
}> = [
  { value: 'all', label: 'All statuses' },
  { value: 'online', label: 'Online' },
  { value: 'warning', label: 'Warning' },
  { value: 'offline', label: 'Offline' },
  { value: 'unknown', label: 'Unknown' },
];
