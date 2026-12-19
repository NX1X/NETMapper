# Admin - credentials rotation

This guide covers every secret in a NETMapper deployment and how to rotate
each one. Read the blast-radius column before taking action; some rotations
cause downtime or require re-entering credentials in the UI.

---

## NETMAPPER_ENCRYPTION_KEY

### What it protects

The backend encrypts these columns with Fernet using this key
(`EncryptedString` / `EncryptedJSON` in `backend/netmapper/database.py` and
`backend/netmapper/crypto.py`):

- `Switch.password`, `Switch.ssh_key_private` and `Switch.ssh_key_passphrase`.
- `NotificationChannel.config` (webhook URLs, Slack and Teams URLs, Telegram
  bot tokens, HMAC signing secrets and similar).
- `UserAIConfig.api_key` (AI provider keys).
- `DhcpSource.password_enc`.
- `User.totp_secret_encrypted` (2FA secrets).
- `OrganizationSettings.org_webhook_secret` and `org_webhook_secret_prev`.
- The metrics token set in **Settings > Advanced**: the `system_settings`
  row with key `metrics_token`. It is encrypted by `crypto.encrypt`, not by
  a column type, so a re-encryption script must handle it separately. You
  can also delete the row and set the token again in the UI after the
  rotation. Until then, `/metrics` refuses every request, because the gate
  fails closed when the stored token cannot be decrypted.

The backend reads the key from the `NETMAPPER_ENCRYPTION_KEY` environment
variable at runtime. It never stores the key in the database.

### Blast radius of rotation

**This is a destructive operation.** If you swap the key without
re-encrypting, the backend cannot decrypt any of the columns above. Every
switch fails to scan (SSH authentication errors). Every notification-channel
test fails. Stored AI keys and DHCP source passwords become unreadable, and
users with 2FA cannot complete the second step.

There is no in-app key rotation wizard in the current release. The safe
procedure needs a one-off migration script.

### Rotation procedure

1. Take a `pg_dump` backup BEFORE starting. Store it alongside the OLD key.
   You need both to recover if anything goes wrong.

2. Write a migration script that:
   - Reads every encrypted column listed above through SQLAlchemy. The ORM
     decrypts with the current key in `.env`.
   - Holds the plaintext in memory.
   - Switches to the new key value in the process environment.
   - Re-writes each row through the ORM, so `EncryptedString` and
     `EncryptedJSON` re-encrypt with the new key.

   `crypto.py` caches the Fernet instance, so the script must reset that
   cache after it changes the key. The project does not ship or test such a
   script, so run yours on a copy of the database first.

3. Run the migration script in a maintenance window with the backend stopped.

4. Update `.env` with the new key value.

5. Restart the backend and verify with `GET /ready` and a manual scan.

6. Update your out-of-band key backup with the new value.

### Key loss

If the key is lost and no backup exists, every value in the columns above is
permanently unrecoverable. You must re-enter every switch credential,
notification-channel secret, AI key and DHCP source password by hand. Users
must set up 2FA again. The database rows can stay, but the ciphertext
columns must be cleared and re-written.

---

## NETMAPPER_JWT_SECRET

### What it protects

The JWT signing secret is used to sign and verify every access token issued by
`POST /auth/login`. It is not used to encrypt data at rest.

### Blast radius of rotation

Rotating the JWT secret immediately invalidates all outstanding access tokens.
Every logged-in user gets a 401 on their next request and must re-login.
Stored passwords, switch credentials, and notification secrets are unaffected.

### Rotation procedure

1. Generate a new secret:
   ```bash
   python3 -c "import secrets; print(secrets.token_urlsafe(48))"
   ```

2. Update `NETMAPPER_JWT_SECRET` in `.env`.

3. Restart the backend. All currently-valid tokens are invalidated immediately.

4. Inform users that they will need to re-login. There is no grace period.

---

## Switch passwords

Each switch has a `password` field that is individually encrypted at rest. To
rotate a single switch's SSH password:

1. Log in to the switch over console or another out-of-band path and change the
   SSH user password on the switch itself.

2. In NETMapper, go to **Switches**, click the switch row, and update the
   Password field with the new value.

3. Save. The new value is encrypted with `NETMAPPER_ENCRYPTION_KEY` before it
   is written.

4. Run a manual scan (`POST /scan` or the "Scan now" button) to verify
   connectivity.

There is no bulk rotation UI in the current release. For mass rotation, update
each switch row via `PUT /switches/{id}` with an admin token.

---

## Notification-channel secrets

Notification-channel configs (Slack webhook URLs, Teams webhook URLs, Telegram
bot tokens, HMAC signing secrets) are stored encrypted in the
`NotificationChannel.config` JSON blob.

To rotate a channel secret:

1. Obtain the new secret from the provider (Slack, Teams, Telegram, etc.).

2. In NETMapper, go to **Settings -> Alerting -> Notification Channels**, edit
   the channel, and enter the new secret.

3. Save. Use the "Send test" button to verify delivery.

For channels that use HMAC webhook signing, the receiving endpoint must be
updated to expect the new secret before you save the change in NETMapper,
otherwise the first notification after the rotation will fail HMAC verification.

---

## API tokens (admin-issued tokens)

Admins manage API tokens through the API (`/admin/api-tokens`). These routes
need an admin cookie session. An API token, or a login token sent as an
`Authorization: Bearer` header, gets 403, so a leaked token cannot mint or
rotate tokens. The user routes (create, change, delete, reset password,
assign role, unlock, force rotation) and the 2FA changes follow the same
rule. To rotate a token:

```bash
curl -c cookies.txt -X POST https://your-host/auth/login/json \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "your-password"}'
CSRF=$(grep csrf_token cookies.txt | awk '{print $NF}')

curl -b cookies.txt -X POST https://your-host/admin/api-tokens/{id}/rotate \
  -H "X-CSRF-Token: $CSRF"
```

1. Copy the new token value from the response. It is shown once and not
   stored in recoverable form.
2. Update any automation or integrations that use the old token.

The backend rejects the old token immediately after the rotation. A revoked
token cannot be rotated (the call returns 400); create a new token instead.
Token management always needs the `X-CSRF-Token` header on `POST` and
`DELETE`.

---

## POSTGRES_PASSWORD

Rotating the Postgres password requires coordinating the database role and the
`DATABASE_URL` environment variable simultaneously.

1. Connect to Postgres and change the role password:
   ```sql
   ALTER USER netmapper WITH PASSWORD 'new-password';
   ```

   With Docker Compose:
   ```bash
   docker compose exec db psql -U "${POSTGRES_USER}" -d postgres \
     -c "ALTER USER ${POSTGRES_USER} WITH PASSWORD 'new-password';"
   ```

2. Update the stored value:
   - Docker Compose: set `POSTGRES_PASSWORD` in `.env`. The compose file
     builds the backend's `DATABASE_URL` from it.
   - Bare-metal: update `DATABASE_URL` in `/etc/netmapper/.env`.

3. Restart the backend (`docker compose up -d backend` or
   `sudo systemctl restart netmapper`).

`POSTGRES_PASSWORD` sets the role password only when the database volume is
first initialised. Changing it later does NOT change the role password, so
step 1 is required.

---

## Summary table

| Secret | Blast radius | Requires migration script | Causes downtime |
|--------|-------------|--------------------------|-----------------|
| NETMAPPER_ENCRYPTION_KEY | All encrypted columns unreadable (switch credentials, notification secrets, AI keys, DHCP passwords, 2FA secrets) | Yes | Yes (maintenance window) |
| NETMAPPER_JWT_SECRET | All users must re-login | No | No |
| Switch password | One switch fails to scan | No | No |
| Notification channel secret | One channel fails to deliver | No | No |
| API token | One token invalidated | No | No |
| Metrics token (`.env` or Settings > Advanced) | Prometheus gets 401 until its scrape config has the new token | No | No |
| POSTGRES_PASSWORD | Backend cannot connect to DB | No | Yes (brief) |
