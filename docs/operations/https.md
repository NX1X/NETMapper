# HTTP / HTTPS Setup

## Deployment topologies

**Use HTTPS.** NETMapper holds switch credentials. Over plain HTTP, passwords,
session cookies and your network inventory cross the network in clear text.
The recommended setup is the `docker-compose.https.yml` overlay (below), or
your own TLS proxy in front of the stack.

Run NETMapper on the management network behind a firewall, ideally behind a
zero-trust access proxy (Cloudflare Access, Tailscale, a VPN). Do not expose
it to the internet directly.

NETMapper ships three compose files. Pick the setup that matches where you
deploy:

| Mode | Command | Ports | TLS | Use when |
|---|---|---|---|---|
| **HTTPS (recommended)** | `docker compose -f docker-compose.yml -f docker-compose.https.yml up -d` | nginx on `80` (ACME + 301 to 443) and `443` (TLS), on `NETMAPPER_BIND` | Let's Encrypt | Every deployment that has a DNS name. |
| **Plain HTTP** | `docker compose up -d` | frontend on `NETMAPPER_BIND:NETMAPPER_HTTP_PORT` (default `0.0.0.0:80`) | none | A trusted internal network, or your own TLS proxy in front (see below). |
| **Dev** | `docker compose -f docker-compose.dev.yml up -d --build` | `127.0.0.1` only: frontend on `5173`, backend on `8000`, Postgres on `5432` | none | Local development from source. |

**How the two release modes differ on port 80:**

- **`docker-compose.https.yml`** - a dedicated nginx owns 80 and 443. Port 80
  serves only the ACME HTTP-01 challenge for certbot and redirects
  everything else to `https://<DOMAIN_NAME>` with a `301`. Real traffic is
  HTTPS-only. The overlay removes the frontend's host port, so the app
  containers are reachable only inside the compose network.
- **`docker-compose.yml`** - the frontend container's nginx serves the SPA
  and proxies the API. It listens on 8080 inside the stack and is published
  on `NETMAPPER_BIND:NETMAPPER_HTTP_PORT`, plain HTTP, no redirect. The
  default bind address `0.0.0.0` is every interface, so other machines on
  the LAN can reach it. The backend port 8000 is not published.

**Plain HTTP quick start (trusted network only):**

```bash
# .env: NETMAPPER_VERSION and the two image digests from the release notes,
# plus POSTGRES_PASSWORD, POSTGRES_OWNER_PASSWORD, POSTGRES_APP_PASSWORD,
# NETMAPPER_ENCRYPTION_KEY and NETMAPPER_JWT_SECRET.
# For plain http:// access also set NETMAPPER_COOKIE_SECURE=false.
docker compose up -d
# App is now at http://<host>/   (SPA)   and   http://<host>/auth/...  (API)
```

The frontend closes the connection (nginx `444`) for a Host it does not
know. It knows `localhost`, IP addresses and `frontend`. To reach the app by
a DNS name over plain HTTP, set `NETMAPPER_SERVER_NAMES` in `.env`, for
example `NETMAPPER_SERVER_NAMES=netmapper netmapper.lan`.

---

## Why NETMapper does not terminate TLS itself

The backend is a FastAPI/Uvicorn application. Uvicorn can accept TLS
directly (`--ssl-keyfile`, `--ssl-certfile`), but TLS inside the application
process is not the recommended production pattern. Instead, a dedicated
reverse proxy (nginx, Caddy, HAProxy) sits in front and:

- Terminates TLS with certificates from Let's Encrypt or your internal CA.
- Renews certificates without touching the application process.
- Serves HTTP/2 or HTTP/3 without application code changes.
- Adds standard security headers (HSTS, X-Frame-Options and so on) in one
  place.
- Lets several applications share one domain without port conflicts.

You have two options: the `docker-compose.https.yml` overlay (next section),
or your own reverse proxy on the host in front of the plain HTTP stack.

---

## Docker Compose with nginx + certbot

`docker-compose.https.yml` adds an nginx container and a certbot container
to the release stack. The nginx config is inline in that file, so the two
compose files are all you need. It needs Docker Compose 2.23.1 or later.

nginx needs a certificate to serve HTTPS, and certbot needs nginx on port 80
to get one. The overlay solves this in two phases:

- **No certificate yet:** nginx serves only port 80. It answers the ACME
  challenge path and returns `503` for everything else.
- **Certificate found:** nginx serves the app on 443. Port 80 redirects to
  HTTPS and still answers the challenge path, for renewals.

nginx checks for the certificate each time it starts.

### First start

1. Point a public DNS A record for your domain at the server.
2. Open ports 80 and 443 in your firewall or security group.
3. Add these lines to `.env`:

   ```bash
   DOMAIN_NAME=netmapper.example.com
   LETSENCRYPT_EMAIL=you@example.com
   NETMAPPER_COOKIE_SECURE=true
   NETMAPPER_BASE_URL=https://netmapper.example.com
   COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml
   ```

   `NETMAPPER_BASE_URL` is the public URL for password-reset links. While it
   is empty, password-reset email is disabled. With `COMPOSE_FILE` set, plain `docker compose` uses both files. The
   backup, upgrade and rollback scripts use it too. Without
   `LETSENCRYPT_EMAIL`, certbot registers `admin@<DOMAIN_NAME>`.

4. Start the stack:

   ```bash
   docker compose up -d
   ```

   `docker compose logs nginx` shows `no certificate for <domain> yet`.

5. Get the certificate:

   ```bash
   docker compose run --rm certbot
   ```

6. Restart nginx, so it loads the certificate:

   ```bash
   docker compose restart nginx
   ```

   `docker compose logs nginx` now shows `serving HTTPS on 443`.

7. Open `https://<DOMAIN_NAME>/`.

If step 5 fails, check that DNS points at this host and that port 80 is
reachable from the internet. Then run step 5 again.

### What nginx routes

- Port 80, Host `DOMAIN_NAME`: the ACME challenge path. Everything else
  redirects to `https://<DOMAIN_NAME>`. The redirect uses the configured
  domain, never the Host header the client sent.
- Port 443, Host `DOMAIN_NAME`: everything goes to `frontend:8080`. The
  frontend nginx serves the app, proxies the API to the backend and adds the
  security headers, exactly as on the plain HTTP port.
- Any other Host: port 80 closes the connection without an answer (`444`).
  On port 443 the TLS handshake is refused for any other name (SNI), so the
  certificate is not shown. A request with the right SNI but another Host
  header is closed too.

TLS: versions 1.2 and 1.3. For TLS 1.2 only ECDHE key exchange with AES-GCM
or ChaCha20-Poly1305 is allowed (no CBC ciphers).

The overlay also gives the frontend nginx a drop-in file: it accepts Host
`DOMAIN_NAME`, and it takes the client address from the `X-Forwarded-For`
that the overlay nginx sets (it trusts only that nginx's fixed address). The
overlay nginx overwrites `X-Forwarded-For` with the address it sees, so a
client cannot inject its own value.

After you change `DOMAIN_NAME`, run
`docker compose up -d --force-recreate nginx frontend`. Compose does not
always recreate a container when only an inline config changed.

### Renewal

The certificate files live in the `certbot_conf` volume at
`/etc/letsencrypt/live/<DOMAIN_NAME>/`. certbot does not renew them by
itself. Run this daily from a cron job or a systemd timer, in the
NETMapper directory:

```bash
docker compose run --rm certbot renew --quiet && docker compose exec nginx nginx -s reload
```

### Your own certificate

To use your own certificate instead of Let's Encrypt:

1. Copy `fullchain.pem` and `privkey.pem` into the `certbot_conf` volume, at
   `/etc/letsencrypt/live/<DOMAIN_NAME>/`.
2. Run `docker compose restart nginx`.

Skip the certbot steps and the renewal job in that case.

---

## Your own reverse proxy on the host

Run the plain HTTP stack on a free local port, and let a reverse proxy on
the host terminate TLS. In `.env`:

```bash
NETMAPPER_BIND=127.0.0.1
NETMAPPER_HTTP_PORT=8080
NETMAPPER_SERVER_NAMES=netmapper.example.com
NETMAPPER_TRUSTED_PROXY=10.247.53.1
NETMAPPER_BASE_URL=https://netmapper.example.com
```

- `NETMAPPER_BIND=127.0.0.1` publishes the port on the loopback interface
  only, so users cannot bypass the proxy.
- `NETMAPPER_SERVER_NAMES` must hold the name your proxy sends as Host.
  Otherwise the frontend closes the connection.
- `NETMAPPER_TRUSTED_PROXY` is the address the frontend sees for your host
  proxy: the gateway of the stack network, `<NETMAPPER_SUBNET_PREFIX>.1`
  (default `10.247.53.1`). The frontend then takes the client address from
  the `X-Forwarded-For` your proxy sets. Set it only together with
  `NETMAPPER_BIND=127.0.0.1`.

The frontend container proxies the API itself, so the reverse proxy needs
only one upstream: `http://127.0.0.1:8080`. Keep
`NETMAPPER_COOKIE_SECURE=true` (the default).

### nginx + certbot on the host

Prerequisites:

- A public DNS A record for `netmapper.example.com` pointing at your server.
- Port 80 and 443 open in your firewall or security group.
- `nginx` and `certbot` with the `python3-certbot-nginx` plugin installed.

Create `/etc/nginx/sites-available/netmapper`. Replace
`netmapper.example.com` with your domain:

```nginx
server {
    listen 80;
    server_name netmapper.example.com;

    # certbot uses /.well-known/acme-challenge for HTTP-01 challenges.
    location /.well-known/acme-challenge/ {
        root /var/www/certbot;
    }

    # Redirect all other HTTP to HTTPS.
    location / {
        return 301 https://netmapper.example.com$request_uri;
    }
}

server {
    listen 443 ssl http2;
    server_name netmapper.example.com;

    ssl_certificate     /etc/letsencrypt/live/netmapper.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/netmapper.example.com/privkey.pem;
    include             /etc/letsencrypt/options-ssl-nginx.conf;
    ssl_dhparam         /etc/letsencrypt/ssl-dhparams.pem;

    # Security headers.
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
    add_header X-Frame-Options DENY always;
    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    # The frontend container serves the SPA and proxies the API.
    location / {
        proxy_pass         http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header   Host $host;
        proxy_set_header   X-Real-IP $remote_addr;
        # First hop: overwrite, so a client cannot inject its own value.
        proxy_set_header   X-Forwarded-For $remote_addr;
        proxy_set_header   X-Forwarded-Proto https;
        proxy_read_timeout 120s;
    }
}
```

Enable the site and test:

```bash
sudo ln -s /etc/nginx/sites-available/netmapper /etc/nginx/sites-enabled/netmapper
sudo nginx -t
sudo systemctl reload nginx
```

Obtain a certificate:

```bash
sudo certbot --nginx -d netmapper.example.com
```

certbot edits the nginx config to add the certificate paths and sets up
automatic renewal through a systemd timer or a cron job. Check that renewal
works:

```bash
sudo certbot renew --dry-run
```

### Caddy 2 on the host

If you prefer not to manage certbot, Caddy obtains and renews Let's Encrypt
certificates natively. Install Caddy from the official package repository
(`https://caddyserver.com/docs/install`), then create `/etc/caddy/Caddyfile`:

```
netmapper.example.com {
    reverse_proxy localhost:8080 {
        header_up X-Forwarded-Proto https
    }
}
```

Caddy obtains and renews the certificate, sets HSTS and enables HTTP/2.
Start and enable it:

```bash
sudo systemctl enable --now caddy
```

Caddy does not need certbot. It stores the certificate files in
`/var/lib/caddy/.local/share/caddy/`.

---

## `.env` notes for HTTPS deployments

### Cookie Secure flag

`NETMAPPER_COOKIE_SECURE` controls whether the `Set-Cookie` response for
`access_token` includes the `Secure` flag. The default is `true`. With a
reverse proxy that terminates TLS:

- Keep `Secure` on (the default). The browser then sends the cookies only
  over HTTPS.
- The flag works because the browser sees an HTTPS connection on port 443.
  The backend does not need to terminate TLS itself.

Set `NETMAPPER_COOKIE_SECURE=false` only when users reach the app over plain
`http://`, for example on a trusted intranet or in local development.
Browsers refuse Secure cookies over plain HTTP, so login fails otherwise.

### CORS origins

If the frontend is served from a different origin than the backend (for
example separate subdomains), set `NETMAPPER_CORS_ORIGINS` for the backend:

```
NETMAPPER_CORS_ORIGINS=https://netmapper.example.com
```

The release `docker-compose.yml` does not pass this variable to the backend
container, so add it to the backend `environment:` block as well.

If the frontend and the backend share one origin (the default compose setup,
where nginx proxies both), CORS headers are not needed. Leave the variable
unset.

With `NETMAPPER_ENV=production` and `NETMAPPER_CORS_ORIGINS` unset, the
backend denies all cross-origin requests (fail-closed). Set the variable
before you go to production if your topology needs cross-origin requests.

### Trusted proxies

The client address reaches the backend through a chain of proxies. Each
link trusts only the one before it:

| Link | Setting | Compose default |
|---|---|---|
| Backend (uvicorn) | `NETMAPPER_FORWARDED_ALLOW_IPS`: the addresses whose `X-Forwarded-For` uvicorn believes. The backend refuses to start with `*`, `0.0.0.0`, `::`, an IPv4 prefix shorter than /8 or an IPv6 prefix shorter than /16. | The frontend nginx only, `<NETMAPPER_SUBNET_PREFIX>.10`. Set by `docker-compose.yml`; you do not set it in `.env`. |
| Frontend nginx | Overwrites `X-Forwarded-For` with the address it sees. With a trusted proxy in front (`set_real_ip_from`), that is the client address from the proxy's header. | Trusts the HTTPS overlay nginx (`<prefix>.11`) when the overlay is used, else `NETMAPPER_TRUSTED_PROXY` if set, else nobody. The frontend refuses to start when `NETMAPPER_TRUSTED_PROXY` breaks the same rule as the backend setting. |
| HTTPS overlay nginx, or your own proxy | Must overwrite `X-Forwarded-For` with `$remote_addr` (it is the first hop). | The overlay does this. |

So a client cannot forge its address in the audit log or the login rate
limit: an `X-Forwarded-For` header it sends is replaced at the first hop.

- Bare metal: the systemd unit starts uvicorn with
  `--forwarded-allow-ips=127.0.0.1` (the local nginx).
- Helm: set `forwardedAllowIps` to the pod CIDR of your ingress controller
  (see [docs/install/helm.md](../install/helm.md)).
