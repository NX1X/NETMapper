// The in-app guide viewer: loads the bundled guide, renders it safely, and
// links to the same file online.

import { render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Docs } from './Docs';

const MANIFEST = {
  docs: [
    { path: 'user-guide.md', title: 'User guide' },
    { path: 'admin/ssh-host-keys.md', title: 'Admin - SSH host keys' },
  ],
  images: [],
};

const GUIDE = [
  '# Admin - SSH host keys',
  '',
  'Every SSH device has a host key.',
  '',
  '## Status of a key',
  '',
  'See [the user guide](../user-guide.md#devices) and [policy](../../SECURITY.md).',
  '',
  '<script>window.__pwned = true</script>',
  '',
  '[bad](javascript:alert(1))',
].join('\n');

function mockFetch(files: Record<string, string | null>) {
  const fetchMock = vi.fn(async (url: string) => {
    const body = files[url];
    if (body === undefined || body === null) {
      return { ok: false, status: 404, text: async () => '', json: async () => ({}) };
    }
    return { ok: true, status: 200, text: async () => body, json: async () => JSON.parse(body) };
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

describe('<Docs />', () => {
  beforeEach(() => {
    window.location.hash = '#/docs?path=admin%2Fssh-host-keys.md&section=status-of-a-key';
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    window.location.hash = '';
  });

  it('renders the bundled guide with GitHub heading ids and safe links', async () => {
    const fetchMock = mockFetch({
      '/help/docs/manifest.json': JSON.stringify(MANIFEST),
      '/help/docs/admin/ssh-host-keys.md': GUIDE,
    });
    const scrollSpy = vi.fn();
    Element.prototype.scrollIntoView = scrollSpy;

    render(<Docs />);

    const heading = await screen.findByRole('heading', { name: 'Status of a key' });
    expect(heading).toHaveAttribute('id', 'status-of-a-key');
    await waitFor(() => expect(scrollSpy).toHaveBeenCalled());
    expect(fetchMock).toHaveBeenCalledWith('/help/docs/admin/ssh-host-keys.md', expect.anything());

    // Relative guide link stays in the app.
    expect(screen.getByRole('link', { name: 'the user guide' })).toHaveAttribute(
      'href',
      '#/docs?path=user-guide.md&section=devices'
    );
    // File outside docs/ goes to GitHub.
    const policy = screen.getByRole('link', { name: 'policy' });
    expect(policy.getAttribute('href')).toMatch(
      /^https:\/\/github\.com\/NX1X\/NETMapper\/blob\/(main|v[\d.]+)\/SECURITY\.md$/
    );
    expect(policy).toHaveAttribute('target', '_blank');
    // Raw HTML is text, and a javascript: link is not a link.
    expect(screen.getByText('<script>window.__pwned = true</script>')).toBeInTheDocument();
    expect(document.querySelector('[data-testid="markdown-doc"] script')).toBeNull();
    expect(screen.queryByRole('link', { name: 'bad' })).not.toBeInTheDocument();
    expect((window as unknown as Record<string, unknown>).__pwned).toBeUndefined();
  });

  it('shows the version and an "Open online" link to the same file and section', async () => {
    mockFetch({
      '/help/docs/manifest.json': JSON.stringify(MANIFEST),
      '/help/docs/admin/ssh-host-keys.md': GUIDE,
    });
    render(<Docs />);
    expect(screen.getByTestId('docs-version-chip')).toHaveTextContent(/this install/);
    const online = screen.getByRole('link', { name: /open online/i });
    expect(online.getAttribute('href')).toMatch(
      /^https:\/\/github\.com\/NX1X\/NETMapper\/blob\/(main|v[\d.]+)\/docs\/admin\/ssh-host-keys\.md#status-of-a-key$/
    );
    expect(online).toHaveAttribute('rel', 'noopener noreferrer');
    // Guide list from the manifest.
    expect(await screen.findByRole('link', { name: 'Admin - SSH host keys' })).toHaveAttribute(
      'aria-current',
      'page'
    );
  });

  it('refuses a path that is not a bundled guide', async () => {
    window.location.hash = '#/docs?path=..%2F..%2Fetc%2Fpasswd';
    const fetchMock = mockFetch({ '/help/docs/manifest.json': JSON.stringify(MANIFEST) });
    render(<Docs />);
    expect(await screen.findByText(/not in this version/i)).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('says so when the build has no guides', async () => {
    mockFetch({});
    render(<Docs />);
    expect(await screen.findByText(/not part of this build/i)).toBeInTheDocument();
  });
});
