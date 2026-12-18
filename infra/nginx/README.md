# nginx reverse-proxy sample

Sample config for fronting NETMapper with your own nginx (TLS termination,
HSTS, security headers, static-asset caching).

This is an **example**, not the supported install path. For TLS with the
release Compose stack, use the HTTPS overlay instead:

```bash
docker compose -f docker-compose.yml -f docker-compose.https.yml up -d
```

See [docs/operations/https.md](../../docs/operations/https.md). Use this
sample only if you run your own edge proxy (nginx, Caddy, Traefik, HAProxy,
Cloudflare and so on).

## How the release stack is wired

- The `frontend` service serves the app and proxies the API to `backend`.
  It listens on port 8080 inside the Compose network.
- The `backend` service serves only the API, on port 8000.
- Both run on the Compose network `netmapper`. Compose prefixes it with the
  project name, for example `netmapper_netmapper` when the project is
  called `netmapper`. Check with `docker network ls`.

## Run alongside docker-compose

1. Get a certificate, for example with Let's Encrypt:

   ```bash
   sudo certbot certonly --standalone -d netmapper.example.com
   ```

2. Edit `nginx.conf`. Replace `netmapper.example.com` with your hostname
   in both `server_name` lines. The `netmapper_frontend` upstream points at
   `frontend:8080`, the frontend service of the release Compose file.

3. Tell the frontend nginx about this proxy. The frontend accepts only
   IP addresses, `localhost` and `frontend` as Host by default, and it
   closes the connection for any other name. It also sees this proxy, not
   the client, as the peer address. Create a drop-in file, for example
   `frontend-proxy.conf`:

   ```nginx
   server_name netmapper.example.com;
   set_real_ip_from 172.30.0.0/24;
   ```

   Use your hostname, and the address or subnet of this proxy on the
   Compose network (`docker network inspect netmapper_netmapper`). Trust
   only addresses that clients cannot use directly. Mount the file into the
   frontend at `/etc/nginx/netmapper.d/`, for example in a
   `docker-compose.override.yml`:

   ```yaml
   services:
     frontend:
       volumes:
         - ./frontend-proxy.conf:/etc/nginx/netmapper.d/frontend-proxy.conf:ro
   ```

4. Run nginx on the same Compose network:

   ```bash
   docker run -d --name netmapper-nginx \
     --network netmapper_netmapper \
     -p 80:80 -p 443:443 \
     -v $(pwd)/infra/nginx/nginx.conf:/etc/nginx/conf.d/netmapper.conf:ro \
     -v /etc/letsencrypt/live/netmapper.example.com:/etc/nginx/tls:ro \
     nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce
   ```

   The release stack publishes the frontend on host port 80
   (`NETMAPPER_HTTP_PORT`). Set `NETMAPPER_HTTP_PORT` to another port, or
   nginx cannot bind port 80.

5. Verify:

   ```bash
   curl -sf https://netmapper.example.com/health
   ```

## What to change before production

1. **`server_name`**: replace `netmapper.example.com` with your real
   hostname, in both servers. The two `default_server` blocks close the
   connection (444) for every other Host, so requests by IP address also
   fail on this proxy. Port 443 refuses the TLS handshake for unknown names.
2. **TLS cert paths**: the sample reads `/etc/nginx/tls/fullchain.pem` and
   `/etc/nginx/tls/privkey.pem`.
3. **Upstream pool**: `netmapper_frontend` points at the frontend service.
   Change it if your frontend runs elsewhere.
4. **Client IP**: this proxy sets `X-Forwarded-For` to the client address
   and replaces any value the client sent. Keep it that way. The frontend
   must trust this proxy (step 3 above).
5. **Rate limiting**: add a `limit_req_zone` block and `limit_req`
   directives if you want per-IP throttling at the edge. The backend
   already rate-limits the login endpoints with slowapi.

## HSTS warning

The `Strict-Transport-Security` header tells browsers to refuse plain
HTTP for a year. Once you set it, you cannot easily roll back: clients
refuse HTTP until the max-age expires. Test on a staging hostname first.

## Not included

- HTTP/3 / QUIC (nginx 1.25+ supports it, but many distributions need the
  BoringSSL patches; out of scope).
- WebSocket upgrade. NETMapper does not use websockets today. If you add a
  websocket endpoint, add the `Upgrade` and `Connection` headers to the
  `proxy_pass` block.
- Active health checks of the upstream. nginx open source does not
  support them. Use nginx Plus, or Kubernetes liveness and readiness
  probes (the Helm chart sets them).
