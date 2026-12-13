# Build stage
#
# Both base images (node here, nginx-unprivileged below) are pinned by tag
# AND @sha256:<digest>. The tag keeps the version readable; the digest is
# what pins, because a tag is mutable upstream and is not a supply-chain
# guarantee. Renovate (docker:pinDigests) bumps tag and digest together.
FROM node:24.22.3-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5 AS build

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

# Version shown in the UI footer (Login, ForgotPassword, ResetPassword).
# Vite inlines VITE_APP_VERSION at build time. The release workflow passes
# the tag version (v0.1.0 -> 0.1.0); a local build without it shows "dev".
ARG APP_VERSION=dev

# Build the application
RUN VITE_APP_VERSION="${APP_VERSION}" npm run build

# Production stage
#
# nginx-unprivileged, not nginx:alpine: the stock image starts its master
# process as root. This variant runs as uid 101 throughout, keeps its pid and
# temp paths under /tmp, and therefore listens on 8080 rather than 80, since a
# non-root process cannot bind a privileged port. The compose files map the
# host port to 8080.
#
# Same nginx, same maintainer (F5/NGINX), just built to run unprivileged.
FROM nginxinc/nginx-unprivileged:1.30.6-alpine@sha256:f5116ed4606f3eb015dd4a8e28cb9b351476dc0ad4bc6e9f93b19cec130cdf03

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
