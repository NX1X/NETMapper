// NETMapper service worker - PWA shell
// Hand-rolled; no workbox, no vite-plugin-pwa.
//
// Strategy:
//   - /api/*, /auth/*, /scan/*, /switches/*, /devices/*, /neighbors/*,
//     /alerts/*, /notification-channels/*, /alert-rules/*, /scan-schedules/*,
//     /system/*, /health/*, /ready, /stats/*, /ai/*, /dhcp/*, /tools/*,
//     /admin/* -> network-first; fall through to cache on failure only for
//     non-mutating (GET) requests. Errors propagate so callers surface them.
//   - /assets/* and all other static paths -> cache-first.
//   - Navigation requests (Accept: text/html) that fail offline ->
//     serve cached /offline.html.

// Bump the version when a precached file changes, so installed apps drop
// the old cache on activate. v2: the new logo. v3: the 0.3.0 look (the
// cached "/" still points at the old look's assets).
const CACHE_NAME = 'netmapper-v3';

// Resources pre-cached on install.
const PRECACHE_URLS = [
  '/',
  '/offline.html',
  '/logo.svg',
  '/manifest.webmanifest',
];

// URL prefixes that are always served network-first (backend API paths).
const NETWORK_FIRST_PREFIXES = [
  '/api/',
  '/auth/',
  '/scan',
  '/switches',
  '/devices',
  '/neighbors',
  '/alerts',
  '/notification-channels',
  '/alert-rules',
  '/scan-schedules',
  '/system',
  '/health',
  '/ready',
  '/stats/',
  '/ai/',
  '/dhcp',
  '/tools',
  '/admin',
];

function isNetworkFirst(url) {
  const pathname = new URL(url).pathname;
  return NETWORK_FIRST_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

function isNavigationRequest(request) {
  return request.mode === 'navigate' ||
    (request.method === 'GET' && request.headers.get('accept')?.includes('text/html'));
}

// ---------------------------------------------------------------------------
// Install - pre-cache the app shell
// ---------------------------------------------------------------------------
self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(PRECACHE_URLS))
  );
  // Take over immediately so the updated SW applies without waiting for
  // existing tabs to close.
  self.skipWaiting();
});

// ---------------------------------------------------------------------------
// Activate - purge old cache versions
// ---------------------------------------------------------------------------
self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((key) => key !== CACHE_NAME)
          .map((key) => caches.delete(key))
      )
    )
  );
  // Claim existing clients so the active SW controls all open tabs.
  self.clients.claim();
});

// ---------------------------------------------------------------------------
// Fetch - routing logic
// ---------------------------------------------------------------------------
self.addEventListener('fetch', (event) => {
  // Only intercept GET requests (mutations must always go to the network).
  if (event.request.method !== 'GET') return;

  const url = event.request.url;

  // Network-first for backend API routes.
  if (isNetworkFirst(url)) {
    event.respondWith(
      fetch(event.request).catch(() => {
        // For navigation requests that fail offline, return offline page.
        if (isNavigationRequest(event.request)) {
          return caches.match('/offline.html');
        }
        // For API requests return a synthetic 503 so callers surface the error.
        return new Response(JSON.stringify({ detail: 'Offline' }), {
          status: 503,
          headers: { 'Content-Type': 'application/json' },
        });
      })
    );
    return;
  }

  // Cache-first for static assets and all other paths.
  event.respondWith(
    caches.match(event.request).then((cached) => {
      if (cached) return cached;

      return fetch(event.request).then((response) => {
        // Only cache successful opaque or same-origin responses.
        if (!response || response.status !== 200) return response;
        const cloned = response.clone();
        caches.open(CACHE_NAME).then((cache) => cache.put(event.request, cloned));
        return response;
      }).catch(() => {
        // Navigation fallback when completely offline.
        if (isNavigationRequest(event.request)) {
          return caches.match('/offline.html');
        }
        return new Response('', { status: 503 });
      });
    })
  );
});
