# Admin - first-time setup

This guide covers the steps that a new NETMapper admin must complete after the
stack is running for the first time. It assumes the service is already up and
healthy (`GET /ready` returns `{"status":"ok","database":"ok"}`).

---

## 1. Create the first admin user

The API ships with no users. Until at least one admin user exists, every
mutating endpoint returns 401.

**In the web app.** While no user exists, the web app shows a first-time
setup step instead of the sign-in form. It asks for a one-time setup code.
The Docker installer (`install.sh`) prints the code when it finishes. The
backend also prints it
to its log at each start, on a line that begins with `NETMAPPER SETUP CODE:`:

```bash
docker compose logs backend | grep "SETUP CODE"
```

The code works once, and a backend restart makes a new one. Enter it with
the admin username and password.

**From the command line.** The command needs no setup code.

**Docker Compose:**

```bash
docker compose exec backend python -m netmapper.create_admin
```

**Bare-metal:**

```bash
cd /opt/netmapper/src/backend
sudo sh -c 'set -a; . /etc/netmapper/.env; set +a;
  exec runuser -u netmapper -- /opt/netmapper/venv/bin/python -m netmapper.create_admin'
```

The script prompts for a username and then prompts twice for a password via
`getpass` (the password does not appear in shell history or the process list).
It checks the password against the password policy, including the HIBP
k-anonymity check, before it stores a bcrypt hash. The user gets
`role=admin` by default. The script also marks the password as "must
change", so the first login asks for a new password. `--no-must-change`
turns that off.

For automation you can pass `--username` and `--password` on the command line,
but avoid this on shared machines.

---

## 2. Log in

Open the frontend at <http://localhost/> (the release stack) or at
your configured ingress host. Enter the admin credentials you just created.

On first login, the first-run guide opens. It has five steps: add a switch,
run the first scan, look at Devices and Topology, set a scan schedule, and
add an alert channel (optional). Each step links to its page and its guide.
A step is marked done by itself when the data exists, for example when the
first switch is saved.

Click "Close" to see the guide again at the next login. Click "Don't show
again" to stop it. A card on the Dashboard shows the progress until the
required steps are done. To open the guide again, open the account menu at
the top right and click **First-run guide**.

A user whose role cannot do a step sees where to look instead. For example,
a viewer reads "Browse the switches" instead of "Add your first switch".

---

## 3. Configure email alerts (optional)

Alert rules can fire via email. The SMTP settings belong to each email
notification channel, not to `.env`. Open the alerting settings, add a
channel of type `email`, and fill in the SMTP host, port, username,
password, sender, recipient and the STARTTLS option. The backend encrypts
the channel configuration at rest.

Use the "Send test" button to verify delivery before you attach the channel
to a rule.

---

## 4. Add the first switch

Go to **Switches** in the side menu and click **Add Switch**. Required fields:

| Field | Notes |
|-------|-------|
| Name | Human-readable label |
| IP address | Management IP of the switch |
| Username | SSH username |
| Password or SSH key | SSH password, or a private key with an optional passphrase (both encrypted at rest with `NETMAPPER_ENCRYPTION_KEY`) |
| Device type | Vendor/OS - must match a registered scanner in `ScannerFactory`. Leave it blank to detect the vendor from the SSH banner. |

A switch uses either password authentication or SSH key authentication
(`auth_method` is `password` or `ssh_key`).

After saving, click **Start Scan** at the top of the **Switches** or
**Dashboard** page (or use `POST /scan`) to run the first discovery. The
scan runs in the background; a chip in the top bar shows its progress. Once
it finishes, go to **Devices** to see discovered devices.

---

## 5. Add additional users (optional)

Go to the Admin console, open **Users** and add a user. Fill in username and
initial password. To make a user change their password at next login, use
the force-rotation action (`POST /admin/users/{id}/force-password-rotation`).

User roles:

| Role | Capabilities |
|------|-------------|
| admin | Full access including switches, scan, users, audit log, AI config |
| operator | Day to day operation: scans, devices, alerts, schedules |
| viewer | Read-only access |

---

## 6. Configure scan schedules (optional)

Open **Settings** in the side menu, then the **Schedules** tab, and create a
schedule with an interval. You can target a
specific switch or enable "Scan all switches" to include every active switch
automatically.

Scheduled scans are on by default (`NETMAPPER_SCHEDULER_ENABLED`). To turn
them off, change the setting in **Settings > Advanced**, or set
`NETMAPPER_SCHEDULER_ENABLED=false` in `.env` (on bare-metal,
`/etc/netmapper/.env`). Both apply on the next restart. The
separate `NETMAPPER_AUTO_SCAN_ENABLED` switch in **Settings > Advanced** can
also turn scheduled scans off.

---

## 7. Connect an AI provider (optional)

Go to **Settings -> AI**. Add a provider configuration (API key, model name,
base URL for OpenAI-compatible local servers). The key is encrypted at rest.

The AI assistant is read-only: it can query devices, switches, neighbors,
alerts, and stats. It cannot make changes. The tool whitelist is visible at
`GET /ai/tools`.

---

## Security checklist after first setup

- [ ] `NETMAPPER_ENV=production` is in effect. The release compose file and
  the bare-metal systemd unit both set it.
- [ ] `NETMAPPER_ENCRYPTION_KEY` is backed up out of band in a password
  manager or secret store, separate from the database dump.
- [ ] `NETMAPPER_JWT_SECRET` is set to a random value (>= 32 bytes).
- [ ] The session lifetime suits your policy. It defaults to 60 minutes. Change
  it in **Settings > Advanced** (5 to 1440 minutes) or with
  `NETMAPPER_JWT_EXPIRE_MINUTES`.
- [ ] If anything other than your Prometheus can reach the backend on port
  8000, a metrics token is set. Set it in **Settings > Advanced** (stored
  encrypted, never shown again) or with `NETMAPPER_METRICS_TOKEN`.
- [ ] The admin password has been changed from any test value.
- [ ] Admins have turned on TOTP two-factor authentication.
- [ ] A test notification was sent and received.
- [ ] First scan completed successfully.
- [ ] If the UI is reachable over an untrusted network, TLS is in front of it:
  the `docker-compose.https.yml` overlay or your own reverse proxy (nginx,
  Caddy, Traefik, or similar). The backend does not terminate TLS itself.

---

## Next steps

- [docs/admin/credentials-rotation.md](credentials-rotation.md) - how to
  rotate the encryption key, JWT secret, and switch passwords.
- [docs/admin/restore-from-backup.md](restore-from-backup.md) - backup and
  restore procedure.
- [docs/operations/upgrade.md](../operations/upgrade.md) - how to upgrade
  to a new version.
- [docs/troubleshooting/top-20.md](../troubleshooting/top-20.md) - common
  issues and fixes.
