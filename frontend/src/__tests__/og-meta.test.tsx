// Open Graph and Twitter meta tag tests for frontend/index.html.
// What this covers:
//   - frontend/index.html contains og:title meta tag.
//   - frontend/index.html contains og:description meta tag.
//   - frontend/index.html points og:image at a PNG (scrapers reject SVG).
//   - frontend/index.html contains twitter:card meta tag.
//   - frontend/index.html contains twitter:title meta tag.
//   - frontend/index.html contains twitter:description meta tag.
//   - frontend/index.html contains the SVG favicon link pointing to /logo.svg,
//     the .ico fallback, the apple-touch-icon and a theme colour per mode.
//   - public/manifest.webmanifest lists a maskable icon and the brand colours.
//   - public/sw.js uses the cache name that drops the old look.
// Manual smoke equivalent: open index.html in a text editor and confirm all
// OG and Twitter card meta tags are present with non-empty content values.

import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, resolve } from 'path';
import { describe, expect, it } from 'vitest';

// Resolve relative to this file: src/__tests__/og-meta.test.tsx
// Path chain: __tests__ -> src -> frontend -> index.html (two levels up).
// Use import.meta.url for ESM compatibility (no __dirname in ESM).
const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
// __dirname = .../frontend/src/__tests__
// resolve '../../index.html' -> .../frontend/index.html
const indexHtmlPath = resolve(__dirname, '..', '..', 'index.html');
const html = readFileSync(indexHtmlPath, 'utf-8');

describe('frontend/index.html - OpenGraph and meta tags', () => {
  it('contains og:title meta tag', () => {
    expect(html).toContain('og:title');
  });

  it('og:title has content "NETMapper - Network discovery and inventory"', () => {
    expect(html).toContain('NETMapper - Network discovery and inventory');
  });

  it('contains og:description meta tag', () => {
    expect(html).toContain('og:description');
  });

  // A PNG, not the SVG logo: most link-preview scrapers reject SVG, so a
  // regression here means previews of the repository render blank.
  it('points og:image at the PNG preview with its dimensions', () => {
    expect(html).toContain('property="og:image" content="/og-image.png"');
    expect(html).toContain('property="og:image:width" content="1280"');
    expect(html).toContain('property="og:image:height" content="640"');
    expect(html).toContain('og:image:alt');
  });

  it('contains og:type meta tag', () => {
    expect(html).toContain('og:type');
  });

  it('contains og:url meta tag', () => {
    expect(html).toContain('og:url');
    expect(html).toContain('github.com/NX1X/NETMapper');
  });

  it('uses the large-image twitter card', () => {
    expect(html).toContain('name="twitter:card" content="summary_large_image"');
    expect(html).toContain('name="twitter:image" content="/og-image.png"');
  });

  it('contains twitter:title meta tag', () => {
    expect(html).toContain('twitter:title');
  });

  it('contains twitter:description meta tag', () => {
    expect(html).toContain('twitter:description');
  });

  it('favicon link points to /logo.svg, not /vite.svg', () => {
    expect(html).toContain('href="/logo.svg"');
    expect(html).not.toContain('href="/vite.svg"');
  });

  it('links the .ico fallback, the apple-touch-icon and the brand colour', () => {
    expect(html).toContain('<link rel="icon" href="/favicon.ico" sizes="32x32" />');
    expect(html).toContain('<link rel="apple-touch-icon" href="/apple-touch-icon.png" />');
    // One theme colour per mode: the top bar colour of the Field Notebook
    // light and ink night dark themes.
    expect(html).toContain(
      '<meta name="theme-color" content="#fbf9f5" media="(prefers-color-scheme: light)" />',
    );
    expect(html).toContain(
      '<meta name="theme-color" content="#181d24" media="(prefers-color-scheme: dark)" />',
    );
    expect(html).not.toContain('<meta name="theme-color" content="#1f3a5f" />');
  });

  it('manifest has the brand colours and a maskable icon', () => {
    const manifest = JSON.parse(
      readFileSync(resolve(__dirname, '..', '..', 'public', 'manifest.webmanifest'), 'utf-8'),
    ) as {
      theme_color: string;
      background_color: string;
      icons: { src: string; purpose: string }[];
    };
    expect(manifest.theme_color).toBe('#1f3a5f');
    expect(manifest.background_color).toBe('#f7f4ee');
    expect(manifest.icons).toContainEqual(
      expect.objectContaining({ src: '/icon-maskable-512.png', purpose: 'maskable' }),
    );
    // A "purpose": "any" icon must not double as the maskable one: the mask
    // would cut its rounded tile.
    expect(manifest.icons.filter((i) => i.purpose.includes('maskable'))).toHaveLength(1);
  });

  it('service worker cache name is netmapper-v3 (drops the old look)', () => {
    const sw = readFileSync(resolve(__dirname, '..', '..', 'public', 'sw.js'), 'utf-8');
    expect(sw).toContain("const CACHE_NAME = 'netmapper-v3';");
    // Activate deletes every cache with another name, so v2 goes away.
    expect(sw).toContain('.filter((key) => key !== CACHE_NAME)');
    expect(sw).toContain('caches.delete(key)');
  });

  it('page title is "NETMapper - Network discovery and inventory"', () => {
    expect(html).toContain('<title>NETMapper - Network discovery and inventory</title>');
  });
});
