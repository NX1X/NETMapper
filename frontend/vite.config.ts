import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { extensionUiAliasTarget } from './extension-ui-alias'
import { bundledDocs } from './docs-bundle'

// https://vite.dev/config/
export default defineConfig({
  // bundledDocs: copies docs/**/*.md into dist/help/docs/ for the in-app
  // guides (see docs-bundle.ts).
  plugins: [react(), bundledDocs()],
  // Edition extension seam. Must stay in sync with vitest.config.ts.
  resolve: { alias: { '@netmapper/extension-ui': extensionUiAliasTarget() } },
  build: {
    // An earlier `manualChunks` split caused a temporal-dead-zone runtime
    // error: `cannot access lexical declaration 'uO' before initialization`
    // in the vendor chunk. The split created circular chunk-to-chunk
    // imports between `mui` / `vendor` / `react` that Rollup couldn't
    // serialize in a safe initialization order. The Rollup build-time
    // "Circular chunk" warning was the leading indicator; runtime TDZ
    // is the consequence.
    //
    // Reverted to Rollup's default chunking. We get one large `index-*.js`
    // (~1.5 MB, ~470 KB gzip) plus a small reactflow chunk Rollup splits
    // on its own. Lazy-load can come back later via route-level dynamic
    // imports rather than vendor-level manual splits.
    chunkSizeWarningLimit: 1800,
  },
  server: {
    port: 3000,
    proxy: {
      // C2 (load-bearing): All backend API paths are proxied to the FastAPI
      // server so the browser sees same-origin requests. This is required for
      // SameSite=Strict cookies to travel: the backend sets cookies on the
      // /auth/login response and the browser will only send them back if the
      // origin matches. Without this proxy, cross-port requests
      // (localhost:3000 -> localhost:8000) would be treated as cross-site and
      // the HttpOnly access_token cookie would not be sent.
      //
      // NETMAPPER_COOKIE_SECURE=false must be set in the backend .env when
      // running over plain http://localhost (Vite dev server is not HTTPS).
      '/auth': { target: 'http://localhost:8000', changeOrigin: true },
      '/switches': { target: 'http://localhost:8000', changeOrigin: true },
      '/devices': { target: 'http://localhost:8000', changeOrigin: true },
      '/neighbors': { target: 'http://localhost:8000', changeOrigin: true },
      '/alerts': { target: 'http://localhost:8000', changeOrigin: true },
      '/alert-rules': { target: 'http://localhost:8000', changeOrigin: true },
      '/notification-channels': { target: 'http://localhost:8000', changeOrigin: true },
      '/scan': { target: 'http://localhost:8000', changeOrigin: true },
      '/scan-schedules': { target: 'http://localhost:8000', changeOrigin: true },
      '/system': { target: 'http://localhost:8000', changeOrigin: true },
      '/health': { target: 'http://localhost:8000', changeOrigin: true },
      '/ready': { target: 'http://localhost:8000', changeOrigin: true },
      '/capabilities': { target: 'http://localhost:8000', changeOrigin: true },
      '/search': { target: 'http://localhost:8000', changeOrigin: true },
      // Regex keys, so they match like the location block in nginx.conf.
      '^/extensions(/|$)': { target: 'http://localhost:8000', changeOrigin: true },
      '^/ext(/|$)': { target: 'http://localhost:8000', changeOrigin: true },
    },
  },
})
