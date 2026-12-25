// useStartScanAction: the "Start Scan" next action of an empty state.

import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { useStartScanAction } from './useScanAction';
import { ScanActionContext, type ScanAction } from '../contexts/scanActionContextValue';
import { EmptyState } from '../components/EmptyState';
import { PermissionsProvider } from '../components/PermissionsProvider';
import { ADMIN, VIEWER } from '../test/permissions';
import type { PermissionsUser } from '../contexts/permissionsContextValue';

const Page: React.FC = () => {
  const action = useStartScanAction();
  return <EmptyState drawing="devices" title="No devices yet" action={action} />;
};

function renderPage(scan: ScanAction | null, user: PermissionsUser = ADMIN) {
  return render(
    <PermissionsProvider user={user}>
      <ScanActionContext.Provider value={scan}>
        <Page />
      </ScanActionContext.Provider>
    </PermissionsProvider>
  );
}

describe('useStartScanAction', () => {
  it('offers Start Scan and starts a scan', async () => {
    const startScan = vi.fn();
    renderPage({ startScan, scanning: false });
    await userEvent.click(screen.getByRole('button', { name: 'Start Scan' }));
    expect(startScan).toHaveBeenCalledTimes(1);
  });

  it('offers nothing to a user without scan:trigger', () => {
    renderPage({ startScan: vi.fn(), scanning: false }, VIEWER);
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it('offers nothing while a scan runs', () => {
    renderPage({ startScan: vi.fn(), scanning: true });
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it('offers nothing without a provider', () => {
    renderPage(null);
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });
});
