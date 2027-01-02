// The extension seam, exercised with two throwaway manifests: the hook returns
// only the UI parts of the ids that GET /extensions lists, nothing while that
// request is pending or failed, and the router answers "not found" otherwise.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, fireEvent, render, renderHook, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('@netmapper/extension-ui', () => {
  const manifest = (id: string, priority: number) => ({
    id,
    features: [`${id}-feature`],
    pages: [{ id: `ext-${id}`, title: id, render: () => `page of ${id}` }],
    navItems: [{ text: id, icon: null, value: `ext-${id}`, tooltip: id }],
    settingsTabs: [],
    headerWidgets: [],
    gates: [{ id: `${id}-gate`, priority, Gate: () => null }],
    commands: [],
    aboutRows: [],
    aboutDialogSections: [],
  });
  return { default: [manifest('alpha', 10), manifest('beta', 0)] };
});

vi.mock('../services/api', () => ({
  extensionApi: { getEnabledExtensions: vi.fn() },
}));

import { ExtensionRoute } from '../components/ExtensionRoute';
import { extensionApi } from '../services/api';
import {
  refreshExtensions,
  resetExtensions,
  useExtensions,
  type ExtensionContext,
} from './index';

const getEnabled = vi.mocked(extensionApi.getEnabledExtensions);

const enabled = (...ids: string[]) => ({
  extensions: ids.map((id) => ({ id, version: '1.0.0' })),
});

const ctx: ExtensionContext = {
  username: 'u',
  userRole: 'viewer',
  currentPage: 'ext-alpha',
  navigate: vi.fn(),
  reload: vi.fn(),
};

function Router({ pageId }: { pageId: string }) {
  const extensions = useExtensions();
  return <ExtensionRoute pageId={pageId} ctx={ctx} extensions={extensions} />;
}

beforeEach(() => {
  act(() => resetExtensions());
  getEnabled.mockReset();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('useExtensions', () => {
  it('returns only the UI parts of enabled ids', async () => {
    getEnabled.mockResolvedValue(enabled('alpha', 'no-ui'));
    const { result } = renderHook(() => useExtensions());
    await waitFor(() => expect(result.current.status).toBe('ready'));
    expect(result.current.pages.map((p) => p.id)).toEqual(['ext-alpha']);
    expect(result.current.navItems.map((n) => n.value)).toEqual(['ext-alpha']);
    expect(result.current.hasFeature('alpha-feature')).toBe(true);
    expect(result.current.hasFeature('beta-feature')).toBe(false);
  });

  it('orders gates by ascending priority (lowest is outermost)', async () => {
    getEnabled.mockResolvedValue(enabled('alpha', 'beta'));
    const { result } = renderHook(() => useExtensions());
    await waitFor(() => expect(result.current.status).toBe('ready'));
    expect(result.current.gates.map((g) => g.id)).toEqual(['beta-gate', 'alpha-gate']);
  });

  it('refreshExtensions asks again and updates mounted hooks', async () => {
    getEnabled.mockResolvedValue(enabled('alpha', 'beta'));
    const { result } = renderHook(() => useExtensions());
    await waitFor(() => expect(result.current.pages).toHaveLength(2));
    getEnabled.mockResolvedValue(enabled('beta'));
    await act(() => refreshExtensions());
    expect(getEnabled).toHaveBeenCalledTimes(2);
    expect(result.current.navItems.map((n) => n.value)).toEqual(['ext-beta']);
  });

  it('shows nothing while the request is pending', () => {
    getEnabled.mockReturnValue(new Promise(() => {}));
    const { result } = renderHook(() => useExtensions());
    expect(result.current.status).toBe('pending');
    expect(result.current.pages).toEqual([]);
    expect(result.current.gates).toEqual([]);
    expect(result.current.hasFeature('alpha-feature')).toBe(false);
  });

  it('shows nothing when the request fails', async () => {
    getEnabled.mockRejectedValue(new Error('boom'));
    const { result } = renderHook(() => useExtensions());
    await waitFor(() => expect(result.current.status).toBe('error'));
    expect(result.current.pages).toEqual([]);
    expect(result.current.navItems).toEqual([]);
    expect(result.current.gates).toEqual([]);
  });

  it('asks once per session, and again after sign-out', async () => {
    getEnabled.mockResolvedValue(enabled('alpha'));
    const app = renderHook(({ signedIn }) => useExtensions(signedIn), {
      initialProps: { signedIn: true },
    });
    const other = renderHook(() => useExtensions());
    await waitFor(() => expect(other.result.current.status).toBe('ready'));
    expect(getEnabled).toHaveBeenCalledTimes(1);
    other.unmount();

    app.rerender({ signedIn: false });
    expect(app.result.current.pages).toEqual([]);
    expect(getEnabled).toHaveBeenCalledTimes(1);

    getEnabled.mockResolvedValue(enabled('beta'));
    app.rerender({ signedIn: true });
    await waitFor(() => expect(app.result.current.status).toBe('ready'));
    expect(app.result.current.pages.map((p) => p.id)).toEqual(['ext-beta']);
    expect(getEnabled).toHaveBeenCalledTimes(2);
  });

  it('drops a late answer of the previous session', async () => {
    let answer: (v: ReturnType<typeof enabled>) => void = () => {};
    getEnabled.mockReturnValue(new Promise((r) => (answer = r)));
    const app = renderHook(({ signedIn }) => useExtensions(signedIn), {
      initialProps: { signedIn: true },
    });
    await waitFor(() => expect(getEnabled).toHaveBeenCalled());
    app.rerender({ signedIn: false });
    await act(async () => answer(enabled('alpha')));
    expect(app.result.current.status).toBe('pending');
    expect(app.result.current.pages).toEqual([]);
  });
});

describe('extension routes', () => {
  it('renders the page of an enabled extension', async () => {
    getEnabled.mockResolvedValue(enabled('alpha'));
    render(<Router pageId="ext-alpha" />);
    expect(await screen.findByText('page of alpha')).toBeInTheDocument();
  });

  it('waits for the list before it answers "not found"', () => {
    getEnabled.mockReturnValue(new Promise(() => {}));
    render(<Router pageId="ext-alpha" />);
    expect(screen.getByRole('progressbar')).toBeInTheDocument();
    expect(screen.queryByTestId('page-not-found')).not.toBeInTheDocument();
  });

  it('answers "not found" for the page of a disabled extension', async () => {
    getEnabled.mockResolvedValue(enabled('alpha'));
    render(<Router pageId="ext-beta" />);
    expect(await screen.findByTestId('page-not-found')).toBeInTheDocument();
    expect(screen.queryByText('page of beta')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Go to Dashboard' }));
    expect(ctx.navigate).toHaveBeenCalledWith('dashboard');
  });
});

describe('Core boundary', () => {
  const src = resolve(__dirname, '..');

  it('ships an empty Core stub', async () => {
    // In a Core checkout the alias resolves to this very file, so the mock
    // above would replace it too. Load the real module.
    const { default: stub } = await vi.importActual<typeof import('./extension-ui-stub')>(
      './extension-ui-stub',
    );
    expect(stub).toEqual([]);
  });

  it('has no src/extension-ui/ directory', () => {
    expect(existsSync(resolve(src, 'extension-ui'))).toBe(false);
  });

  it('names no edition in src/extensions/', () => {
    // Built from parts, so this file does not match itself.
    const word = new RegExp(`\\b${'pr'}o\\b`, 'i');
    const dir = resolve(src, 'extensions');
    const files = readdirSync(dir, { recursive: true, encoding: 'utf8' });
    expect(files.length).toBeGreaterThan(3);
    for (const file of files) {
      expect(readFileSync(resolve(dir, file), 'utf8'), file).not.toMatch(word);
    }
  });
});
