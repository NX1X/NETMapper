# Troubleshooting - common issues

This page covers 21 common problems for NETMapper operators. Each entry has
the symptom, the cause, and the fix. If your issue is not here, open a
GitHub issue and attach the output of `scripts/collect-diagnostics.sh` (see
[docs/operations/diagnostics.md](../operations/diagnostics.md)). Review the
bundle before you post it: it can contain hostnames and IP addresses.

---

### 1. Can't log in (401)

**Symptom:** The login form returns "Incorrect username or password", or the
API returns 401 even with correct credentials.

**Causes and fixes:**

- No admin user exists yet. Run
  `docker compose exec backend python -m netmapper.create_admin` to create
  the first user.
- Wrong password. An admin can set a new one with
  `POST /admin/users/{id}/reset-password`, or you can re-run
  `create_admin` for the same username.
- `NETMAPPER_JWT_SECRET` changed while you had a session open. The old
  token is now invalid; log in again.
- You reach the app over plain `http://` and `NETMAPPER_COOKIE_SECURE` is
  `true` (the default). Browsers drop Secure cookies on plain HTTP, so the
  session never sticks. Use HTTPS, or set `NETMAPPER_COOKIE_SECURE=false`
  in `.env` and restart.
- Rate limit hit: `POST /auth/login` is throttled at 5 requests/minute per
  IP by default (`NETMAPPER_LOGIN_RATELIMIT`). Wait 60 seconds and try again.

---

### 2. Scan never finishes (stuck pending)

**Symptom:** A scan is triggered, the progress chip shows "pending" or a low
device count, and it never advances.

**Causes and fixes:**

- The switch is unreachable (firewall, wrong IP, SSH not running). Check with
  `ssh <user>@<switch-ip>` from the host.
- SSH credentials are wrong (the scan reports a per-switch error in
  `GET /scans/{id}`). Update the switch credentials on the Switches page and
  re-scan.
- A previous scan is still running and holds the concurrency lock. The API
  returns 409 if you trigger a second scan while one is pending or running.
  Wait for the first scan to complete or time out (the timeout is the
  netmiko SSH connect timeout in the scanner).
- The backend container ran out of memory mid-scan. Check `docker stats` and
  increase the container memory limit.

---

### 3. DHCP source test-connection fails

**Symptom:** The "Test" button on a DHCP source returns an error.

**Causes and fixes:**

- Wrong hostname or port. Verify with `curl -v http://<host>:<port>` from the
  backend container.
- Wrong credentials. Check the username/password or API key in the source
  config.
- For Windows DHCP over WinRM: make sure `ssl`, `auth`, and
  `cert_validation` in `extra_json` match your Windows Server configuration
  (default is NTLM over HTTP on port 5985).
- For ISC dhcpd over SSH: the SSH user must be able to read
  `/var/lib/dhcp/dhcpd.leases` (directly or via `sudo -n cat`).

---

### 4. Frontend shows blank page after upgrade

**Symptom:** After an upgrade, the frontend shows a white page or a
"Loading..." spinner that never resolves.

**Causes and fixes:**

- The browser has a cached copy of the old frontend bundle. Hard-refresh
  (Ctrl+Shift+R / Cmd+Shift+R) or clear the browser cache.
- `.env` pins the new `NETMAPPER_VERSION` but an old
  `NETMAPPER_FRONTEND_DIGEST` (or the other way round). Copy all three
  values from the same release notes, then run `docker compose pull` and
  `docker compose up -d`.
- The frontend container is not healthy. Check `docker compose ps` and
  `docker compose logs frontend` for nginx errors.

---

### 5. Migration fails on upgrade

**Symptom:** After an upgrade, the backend container restarts in a loop with
an Alembic error.

**Causes and fixes:**

- The migration ran against a schema that was already partially migrated
  (e.g., the column already exists). Check `docker compose logs backend` for
  the specific `ProgrammingError` or `DuplicateColumn` message.
- The database was not reachable during the migration. Check that the `db`
  container is healthy: `docker compose ps db`.
- You started a newer version by accident and need to go back. Restore the
  pre-upgrade backup and set the old version and digests in `.env` again.
  See [docs/operations/upgrade.md](../operations/upgrade.md).

---

### 6. AI Chat returns 422 "no active provider"

**Symptom:** `POST /ai/query` returns HTTP 422 with "No active AI provider
configured for this user", or the AI Chat page says no provider is
configured.

**Causes and fixes:**

- No AI provider config has been added for your user. Add one (API key +
  model name) in your AI settings.
- The provider config exists but is not active. Edit the config and turn it
  on.
- The API key is wrong or expired. Use the config's **Test** action; the
  provider's error message comes back in the response.

---

### 7. Anthropic or Gemini returns 401

**Symptom:** AI queries routed to Anthropic or Google Gemini return 401 or
"invalid API key".

**Causes and fixes:**

- NETMapper has native adapters for both. A 401 comes from the provider:
  the key is wrong, revoked, or for another account or project. Create a
  new key at the provider and update the AI config.
- The model name does not exist for that key. Check the model name in the
  AI config against the provider's model list.

---

### 8. Switch shows as "down" but I can ping it

**Symptom:** The Switches page shows a switch with a red status, but the
switch is pingable.

**Causes and fixes:**

- The switch is pingable but SSH is not listening (wrong port, or a firewall
  rule blocks TCP/22 from the NETMapper host). Test with
  `ssh <user>@<switch-ip>`.
- SSH is listening but the credentials stored in NETMapper are wrong. Update
  them on the Switches page and re-scan.
- The scanner for this vendor is mismatched (e.g., a Cisco device was added
  as HP Comware). Check the `device_type` field on the switch row.

---

### 9. Audit log fills up the database

**Symptom:** Disk usage grows; `GET /admin/audit-log` returns many thousands
of rows.

**Causes and fixes:**

- Retention keeps 90 days by default. A daily job prunes older rows at
  03:30 local time.
- Lower the retention with `NETMAPPER_AUDIT_RETENTION_DAYS` in `.env`, or as
  an admin in **Settings > Logs**. Admins can prune on demand from the audit
  log UI.
- Check that the prune job runs: look for audit-prune lines in
  `docker compose logs backend`.

---

### 10. Prometheus cannot scrape `/metrics`

**Symptom:** Prometheus shows the target as down, or `GET /metrics` returns
401.

**Causes and fixes:**

- The frontend nginx does not proxy `/metrics`, so the published port does
  not serve it. Prometheus must reach the backend on port 8000, for example
  from the same Docker network. See
  [docs/integrations/prometheus-grafana.md](../integrations/prometheus-grafana.md).
- `/metrics` is open by default. If you set `NETMAPPER_METRICS_TOKEN`, or
  an admin set a metrics token in **Settings > Advanced**, the scrape must
  send that token as a bearer header, or it gets 401. The `.env` value wins
  over the stored one.
- A token stored in Settings > Advanced is encrypted with
  `NETMAPPER_ENCRYPTION_KEY`. If that key changed, the stored token cannot
  be decrypted and `/metrics` refuses every request. Set the token again in
  Settings > Advanced.

---

### 11. Backup script runs out of disk

**Symptom:** `scripts/backup.sh` fails with "no space left on device".

**Causes and fixes:**

- The backup is written to the same disk as the database. Point
  `NETMAPPER_BACKUP_DIR` (default `/var/lib/netmapper/backups`) at a
  separate volume or mount point.
- `backup.sh` keeps the newest `NETMAPPER_BACKUP_RETENTION` files (default
  30) and deletes older `.dump.gz` files after each run. Lower the value
  to keep fewer.
- Check free space on the host with `df -h`.

---

### 12. Restore complains about FK violation

**Symptom:** During restore, Postgres reports a foreign-key constraint
violation.

**Causes and fixes:**

- The target database is not empty. Use `scripts/restore.sh`: it empties
  the database first. By hand, stop the app and empty the `public` schema
  as the owner role before restoring, then re-apply the grants (full steps
  in [docs/operations/restore.md](../operations/restore.md)):
  ```bash
  docker compose stop backend frontend
  printf 'DROP SCHEMA IF EXISTS public CASCADE;\nCREATE SCHEMA public;\n' | \
    docker compose exec -T db sh -c \
    'exec psql -X -U "$POSTGRES_OWNER_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1'
  ```
  Do not drop and re-create the database as `POSTGRES_USER`: the new
  database would belong to the superuser, and the owner role could then not
  run the migrations.
- The backup was taken from a different version and the FK constraints
  changed. Restore to a fresh stack that runs the version the backup was
  taken from, then upgrade normally.

---

### 13. Locked out after enabling 2FA without saving backup codes

**Symptom:** After enabling TOTP 2FA, you cannot complete the login.

**Causes and fixes:**

- If you still have a backup code, enter it instead of the 6-digit code.
- Core has no admin endpoint to reset another user's 2FA. If you lost both
  the authenticator and the backup codes, clear 2FA in the database:
  ```sql
  UPDATE users
     SET totp_enabled = false, totp_secret_encrypted = NULL,
         backup_codes_json = NULL
   WHERE username = 'your-username';
  ```
  Log in without 2FA and set it up again. Save the backup codes this time.

---

### 14. WelcomeModal keeps showing

**Symptom:** The first-run welcome modal appears on every login, even after
clicking "Don't show again".

**Causes and fixes:**

- The `POST /me/welcome-seen` call failed (network error, CSRF token
  missing). Check the browser console for a failed request.
- The update did not persist. Check `GET /me/welcome-status`. If it still
  reports the welcome as not seen after you clicked "Don't show again", the
  backend write failed. Check `docker compose logs backend` around the time
  of the click.

---

### 15. Frontend can't reach backend (CORS)

**Symptom:** The browser console shows "CORS error" or a missing
`Access-Control-Allow-Origin`.

**Causes and fixes:**

- In the release stack the frontend's nginx proxies the API on the same
  origin, so CORS does not apply. A CORS error means the browser calls the
  backend on another origin, for example `localhost:8000` from a page on
  `localhost:5173`.
- The backend allows cross-origin requests only from the origins in
  `NETMAPPER_CORS_ORIGINS`. In production an unset value allows none. In
  development the default is `http://localhost:5173`.
- Prefer one origin: serve the frontend and proxy the API under the same
  domain in your reverse proxy.

---

### 16. Permission denied on switch SSH

**Symptom:** The scanner reports "Authentication failed" or "Permission
denied" for a specific switch.

**Causes and fixes:**

- Wrong credentials. Update the password or SSH key on the Switches page.
- The SSH user exists but is not allowed to run the `show` commands (common
  on Juniper, where you must allow them explicitly). Check the switch's
  user authorization config.
- Key-exchange negotiation fails with older switches (legacy HP Comware,
  legacy Aruba). Some very old firmware offers only legacy SHA1 algorithms.
  Check the backend log for `no acceptable kex algorithm` and open an issue
  with the vendor and firmware version.

---

### 17. AI replies are slow

**Symptom:** AI Chat queries take 15-60 seconds to return a response.

**Causes and fixes:**

- The provider is a remote API (OpenAI, Groq, OpenRouter and others) with
  network latency from your server. This is expected; the query loop may
  make 2-3 round-trips for tool calls.
- The backend allows up to `MAX_ITERATIONS=5` tool-call rounds before it
  returns. If the model requests many tool calls, latency adds up.
- For local providers (Ollama, LM Studio), the model may be too large for
  the available VRAM. Use a smaller quantized model.

---

### 18. Topology page renders no nodes

**Symptom:** The Topology page loads but the react-flow canvas is empty.

**Causes and fixes:**

- No LLDP/CDP neighbors have been discovered. Run a scan first. The scanner
  collects LLDP data if the vendor supports it (check
  `backend/netmapper/scanners/<vendor>.py` for `get_lldp_neighbors`).
- The switch reports LLDP data but the neighbor rows were not persisted.
  Check `GET /neighbors`. If it returns rows, the frontend is not rendering
  them (check the browser console for errors). If it returns no rows, the
  scanner's LLDP parsing may not match the switch's output format (open a
  bug with the raw LLDP output).
- react-flow needs a browser that supports ResizeObserver. Very old browsers
  will not render the canvas.

---

### 19. Devices grid is slow with a large inventory

**Symptom:** The Devices page takes 5+ seconds to load or becomes
unresponsive with a large device count.

**Causes and fixes:**

- `GET /devices` has no server-side pagination. It returns all matching
  rows and the frontend renders them in x-data-grid. At 40k+ devices this
  is slow.
- As a workaround, narrow the result set with the query filters
  `?switch_id=` and `?active_only=true`.

---

### 20. Device tags are not saved

**Symptom:** Tags added to a device are gone after refreshing the page.

**Causes and fixes:**

- Tags edited on a device row are saved per user with
  `PUT /me/preferences/device_tags`. Check in the browser network tab that
  the call returned 200. Older versions kept them in the browser's
  localStorage; the web app moves them to the server on first load.
- The **Tag selected** bulk action stores tags on the device itself
  (`Device.tags_json`) with `POST /devices/bulk-tag`. A 422 response
  means a tag was invalid. Each tag must match `^[a-zA-Z0-9_-]{1,40}$`:
  letters, digits, `_` and `-`, at most 40 characters.

---

### 21. Scan fails: SSH host key changed or not trusted

**Symptom:** A switch scan or a DHCP source poll fails. The switch page
shows the alert "SSH host key check refused the connection". The switches
table shows a **Key changed** or **Key untrusted** chip, or the DHCP source
row shows a **Host key** chip. The error code is one of
`ssh_host_key_changed`, `ssh_host_key_unknown` or
`ssh_host_key_store_unavailable`.

NETMapper checks the SSH host key before it logs in. When it refuses a key,
it sends no credentials to the device.

**Causes and fixes:**

- `ssh_host_key_changed`: the device presented a key that differs from the
  trusted key. Legitimate reasons are a replaced device (RMA), a factory
  reset, a firmware upgrade that adds a key type, or an address that moves
  between devices. It can also be someone between NETMapper and the
  device. Fix:
  1. Click **Review SSH host key** in the alert on the switch page.
  2. Compare **Presented now** with the fingerprint on the device.
  3. If the two match, click **Trust this key**. If not, do not trust it.
- `ssh_host_key_unknown`: the policy is `strict` and no key is trusted for
  the device yet. Click **Fetch key now** in the **SSH host key** panel,
  check the fingerprint on the device, then click **Trust this key**.
- `ssh_host_key_store_unavailable`: NETMapper could not read or write its
  key store in the database, so it did not connect. Check that the
  database is up, and read the backend log.

Trust, forget and fetch need the permission `ssh_host_keys:manage` (admin
role by default). For the full procedure and how to check a fingerprint,
see [docs/admin/ssh-host-keys.md](../admin/ssh-host-keys.md).
