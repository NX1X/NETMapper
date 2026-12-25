// Links inside the bundled guides.

import { describe, expect, it } from 'vitest';
import { joinDocPath, parseDocsHash, resolveDocImage, resolveDocLink } from './docLinks';

const bundled = new Set(['user-guide.md', 'admin/ssh-host-keys.md', 'troubleshooting/top-20.md']);
const REF = 'v0.3.0';

describe('joinDocPath', () => {
  it('resolves relative paths against the folder of the guide', () => {
    expect(joinDocPath('admin/ssh-host-keys.md', '../user-guide.md')).toBe('user-guide.md');
    expect(joinDocPath('user-guide.md', 'admin/./ssh-host-keys.md')).toBe('admin/ssh-host-keys.md');
    expect(joinDocPath('features.md', '../SECURITY.md')).toBe('../SECURITY.md');
  });
});

describe('resolveDocLink', () => {
  it('keeps links to bundled guides and anchors in the app', () => {
    expect(resolveDocLink('user-guide.md', '#devices', bundled, REF)).toEqual({
      kind: 'internal',
      href: '#/docs?path=user-guide.md&section=devices',
    });
    expect(resolveDocLink('user-guide.md', 'admin/ssh-host-keys.md#dhcp-sources', bundled, REF)).toEqual({
      kind: 'internal',
      href: '#/docs?path=admin%2Fssh-host-keys.md&section=dhcp-sources',
    });
    expect(resolveDocLink('admin/ssh-host-keys.md', '../troubleshooting/top-20.md', bundled, REF)).toEqual({
      kind: 'internal',
      href: '#/docs?path=troubleshooting%2Ftop-20.md',
    });
  });

  it('sends other repository files to GitHub at the build ref', () => {
    expect(resolveDocLink('features.md', '../SECURITY.md', bundled, REF)).toEqual({
      kind: 'external',
      href: 'https://github.com/NX1X/NETMapper/blob/v0.3.0/SECURITY.md',
    });
    expect(resolveDocLink('user-guide.md', 'api/openapi.json', bundled, REF)).toEqual({
      kind: 'external',
      href: 'https://github.com/NX1X/NETMapper/blob/v0.3.0/docs/api/openapi.json',
    });
  });

  it('opens web links outside the app', () => {
    expect(resolveDocLink('user-guide.md', 'https://example.com/x', bundled, REF)).toEqual({
      kind: 'external',
      href: 'https://example.com/x',
    });
  });

  it('refuses unsafe links', () => {
    for (const href of [
      'javascript:alert(1)',
      'JavaScript:alert(1)',
      'data:text/html,<b>x</b>',
      'vbscript:x',
      '//evil.example/x',
      '',
    ]) {
      expect(resolveDocLink('user-guide.md', href, bundled, REF), href).toEqual({ kind: 'none' });
    }
    expect(resolveDocLink('user-guide.md', '../../../etc/passwd', bundled, REF)).toEqual({
      kind: 'none',
    });
  });
});

describe('resolveDocImage', () => {
  it('shows only bundled images', () => {
    const images = new Set(['screenshots/dashboard.webp']);
    expect(resolveDocImage('user-guide.md', 'screenshots/dashboard.webp', images)).toBe(
      '/help/docs/screenshots/dashboard.webp'
    );
    expect(resolveDocImage('user-guide.md', 'https://example.com/a.png', images)).toBeNull();
    expect(resolveDocImage('user-guide.md', 'missing.png', images)).toBeNull();
  });
});

describe('parseDocsHash', () => {
  it('reads the path and section, with the user guide as default', () => {
    expect(parseDocsHash('#/docs?path=admin%2Fssh-host-keys.md&section=x')).toEqual({
      path: 'admin/ssh-host-keys.md',
      section: 'x',
    });
    expect(parseDocsHash('#/docs')).toEqual({ path: 'user-guide.md', section: undefined });
  });
});
