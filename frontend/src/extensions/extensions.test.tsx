// The extension seam itself, exercised with a throwaway manifest: a page, a
// palette command and a gate contributed through `@netmapper/extension-ui`
// must reach the router, the command palette and the gate ordering.
import { describe, expect, it, vi } from 'vitest';

vi.mock('@netmapper/extension-ui', () => ({
  default: {
    edition: 'pro',
    features: ['demo'],
    pages: [{ id: 'ext-demo', title: 'Ext Demo', render: () => null }],
    navItems: [],
    settingsTabs: [],
    headerWidgets: [],
    gates: [
      { id: 'late', priority: 10, Gate: () => null },
      { id: 'early', priority: 0, Gate: () => null },
    ],
    commands: [],
    aboutRows: [],
    aboutDialogSections: [],
  },
}));

import { extensionPageIds, extensions, sortedGates } from './index';

describe('extensions', () => {
  it('exposes contributed page ids to the hash router', () => {
    expect(extensionPageIds).toEqual(['ext-demo']);
    expect(extensions.edition).toBe('pro');
  });

  it('orders gates by ascending priority (lowest is outermost)', () => {
    expect(sortedGates.map((g) => g.id)).toEqual(['early', 'late']);
  });

  it('ships an empty Core stub', async () => {
    // In a Core checkout the alias resolves to this very file, so the mock
    // above would replace it too. Load the real module.
    const { default: stub } = await vi.importActual<typeof import('./extension-ui-stub')>(
      './extension-ui-stub',
    );
    expect(stub.edition).toBe('core');
    const lists: Record<string, unknown> = { ...stub };
    delete lists.edition;
    for (const list of Object.values(lists)) expect(list).toEqual([]);
  });
});
