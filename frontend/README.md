# NETMapper frontend

The React + TypeScript web app for NETMapper. For the feature list, see the
[repository README](../README.md).

## Tech stack

Versions are pinned in `package.json`.

- **Framework**: React 19 with TypeScript 6
- **Build tool**: Vite 8
- **UI library**: MUI (Material UI) 9, with MUI X Data Grid 9
- **Topology canvas**: React Flow (`reactflow` 11)
- **Charts**: Recharts 3
- **Dates**: date-fns 4
- **Tests**: Vitest with Testing Library; Playwright for end-to-end tests
  (see [e2e/README.md](e2e/README.md))

## Getting started

### Prerequisites

- Node.js 26 (the version the Docker build uses) and npm
- The NETMapper backend running on port 8000, started with
  `NETMAPPER_COOKIE_SECURE=false` (the dev server is plain HTTP)

### Install

1. Change to the frontend directory:

   ```bash
   cd frontend
   ```

2. Install exactly what the lockfile pins, without install scripts:

   ```bash
   npm ci --ignore-scripts
   ```

3. Optional: copy the environment template:

   ```bash
   cp .env.example .env
   ```

   `VITE_API_URL` sets the backend URL (`http://localhost:8000` in the
   template). Vite reads it at build time only.

### Development

```bash
npm run dev
```

The dev server listens on `http://localhost:3000`. It proxies the backend
API paths to `http://localhost:8000`, so the browser sees same-origin
requests and the session cookies work.

With `docker-compose.dev.yml` the frontend runs in its container image
instead, on `http://localhost:5173`.

### Checks

```bash
npm run lint      # ESLint
npm run build     # tsc -b, then vite build
npm test          # Vitest, single run
```

Preview a production build with `npm run preview`.

## Troubleshooting

### Backend connection issues

- Check that the backend runs on port 8000.
- Check `VITE_API_URL` in `.env`, then restart the dev server.
- If login fails on plain HTTP, set `NETMAPPER_COOKIE_SECURE=false` for the
  backend.

### Build errors

- Reinstall from the lockfile: `rm -rf node_modules && npm ci --ignore-scripts`.
