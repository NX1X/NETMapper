# The guides (docs/ at the repository root), bundled into the app so the
# in-app help shows the guides of this version (frontend/docs-bundle.ts).
# docs/ is outside this build context, so the build gets it as a named
# context:
#   docker build --build-context docs=docs -f frontend/Dockerfile frontend
# Compose (additional_contexts) and the workflows pass it. Without it this
# empty stage stands in, nothing is pulled, and the build stops with a
# message that names the missing context.
FROM scratch AS docs

# Build stage
#
# Both base images (node here, nginx-unprivileged below) are pinned by tag
# AND @sha256:<digest>. The tag keeps the version readable; the digest is
# what pins, because a tag is mutable upstream and is not a supply-chain
# guarantee. Renovate (docker:pinDigests) bumps tag and digest together.
FROM node:26.14.0-alpine@sha256:454d0b047f8c94058fee4e5c4c05c6ff84eb61989321c334cbb6f343f295a9eb AS build

WORKDIR /app

# Copy manifest + lockfile together. package-lock.json carries an
# integrity (sha512) for every resolved package; "npm ci" installs ONLY
# what the lockfile pins and fails if any tarball's integrity does not
# match. That lockfile integrity is the npm equivalent of pip's
# --require-hashes, so the lockfile must always be committed.
COPY package.json package-lock.json .npmrc ./

# "npm ci" (not "npm install") = reproducible, lockfile-verified install.
# --ignore-scripts (also enforced by .npmrc) blocks malicious post-install
# code per OPSEC-RULES rule 2. The Vite/React deps here do not need scripts.
RUN npm ci --ignore-scripts --no-fund --no-audit

# Copy source code
COPY . .

# The guides: /docs is ../docs of /app, where docs-bundle.ts looks.
COPY --from=docs / /docs/

# Version shown in the UI footer (Login, ForgotPassword, ResetPassword).
# Vite inlines VITE_APP_VERSION at build time. The release workflow passes
# the tag version (v0.1.0 -> 0.1.0); a local build without it shows "dev".
ARG APP_VERSION=dev

# Build the application
RUN VITE_APP_VERSION="${APP_VERSION}" npm run build

# Production stage
#
# The official nginx image (F5/NGINX), made unprivileged here: it runs as
# uid 101 throughout, keeps its pid and temp paths under /tmp, and therefore
# listens on 8080 rather than 80, since a non-root process cannot bind a
# privileged port. The compose files map the host port to 8080. These are
# the same changes the nginxinc/nginx-unprivileged image makes; that image
# lags the official one by weeks, including security releases.
FROM nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce

# 1. Take the Alpine security fixes published after the base image was built.
# 2. Drop what this site never uses: the extra nginx modules (none is loaded)
#    and curl, with the libraries only they need (libxml2, libxslt, libgd,
#    geoip). The healthchecks do not use curl.
# 3. Run unprivileged (see above).
RUN apk upgrade --no-cache \
    && apk del --no-cache nginx-module-acme nginx-module-geoip \
        nginx-module-image-filter nginx-module-njs nginx-module-xslt curl \
    && sed -i '/^user  nginx;/d' /etc/nginx/nginx.conf \
    && sed -i 's,^pid .*,pid        /tmp/nginx.pid;,' /etc/nginx/nginx.conf \
    && sed -i '/^http {/a \    proxy_temp_path /tmp/proxy_temp;\n    client_body_temp_path /tmp/client_temp;\n    fastcgi_temp_path /tmp/fastcgi_temp;\n    uwsgi_temp_path /tmp/uwsgi_temp;\n    scgi_temp_path /tmp/scgi_temp;' /etc/nginx/nginx.conf \
    && chown -R 101:0 /var/cache/nginx /etc/nginx \
    && chmod -R g+w /var/cache/nginx /etc/nginx

USER 101

# Copy built assets from build stage
COPY --from=build /app/dist /usr/share/nginx/html

# Copy nginx configuration
COPY nginx.conf /etc/nginx/conf.d/default.conf

# Start-up check, run by the image entrypoint before nginx: refuses a
# set_real_ip_from drop-in (NETMAPPER_TRUSTED_PROXY) that trusts too many
# addresses. COPY --chmod needs BuildKit, the default builder.
COPY --chmod=0755 docker-entrypoint.d/05-netmapper-check-real-ip.sh /docker-entrypoint.d/

EXPOSE 8080

CMD ["nginx", "-g", "daemon off;"]
