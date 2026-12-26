# Admin - SSH host keys

From 0.2.0, NETMapper checks the SSH host key of every device before it
logs in. This page explains the check, the two policies, and what to do
when NETMapper refuses a key.

## What a host key is

Every SSH server has a host key pair. The server sends its public host key
at the start of each connection. The key proves that you talk to the same
server as last time.

If a different machine takes over the IP address of a switch, it presents
a different host key. Without a check, NETMapper would send that machine the
stored switch password or SSH key.

NETMapper checks the key after the SSH key exchange and before the login.
When it refuses a key, it sends no user name, password or SSH key to the
device.

## What NETMapper checks

These connections check the host key:

- Switch scans.
- Switch auto-detect: **Add Switch** without a device type, and the batch
  import.
- The SSH DHCP sources (all DHCP source types that connect over SSH, and a
  Windows source with transport `ssh`).

A switch with the SSH profile `telnet` connects over Telnet, which has no
host key, so it has no host key check (see
[SSH settings per switch](switch-ssh-settings.md)). A switch with the SSH
profile `legacy` connects with a second SSH library (asyncssh). Its host
key goes through the same check, with the same policy, before login.

Firewall scanners, SNMP and the network tools do not use SSH, so they do
not check a host key.

NETMapper keeps one record for each endpoint (host and SSH port) in its
database, like one line of an OpenSSH `known_hosts` file. Two switches or
DHCP sources with the same host and port share one record. If you delete a
switch and add it again, the record stays.

A record has a trusted key and, at most, one pending key. A pending key is
a key that the device presented but that nobody trusted yet.

## The two policies

Set the policy in **Settings > Advanced** (**SSH host key policy**), or
with `NETMAPPER_SSH_HOST_KEY_POLICY` in `.env`. The value saved in the web
app wins over the environment variable, which is the start value. With
`NETMAPPER_SETTINGS_ENV_LOCK` on, the environment variable wins. See
[configuration.md](../configuration.md#ssh-host-keys).

| Policy | First connection to an endpoint | Key differs from the trusted key |
|---|---|---|
| `accept-new` (default) | NETMapper trusts the key it sees (trust on first use). | Refused. The new key is stored as pending. |
| `strict` | Refused. The key is stored as pending until an admin trusts it. | Refused. The new key is stored as pending. |

The value `auto-add` (accept any key) was removed in 0.2.0. If `.env`
still sets it, NETMapper logs a warning at startup and uses `accept-new`.
Any other unknown value means `strict`.

### Limit of trust on first use

`accept-new` trusts the first key without a check. If a wrong device
answers on the first connection, NETMapper trusts that device's key. For
sensitive sites, use `strict` and compare each fingerprint with the
device before you trust it.

## After the upgrade to 0.2.0

0.1.x did not store host keys. 0.2.0 does not import keys from anywhere,
except the deprecated known-hosts file (see
[The deprecated known-hosts file](#the-deprecated-known-hosts-file)).

- With `accept-new`, the first scan of each switch trusts the key it sees.
  The first poll of each SSH DHCP source does the same.
- With `strict`, every SSH connection is refused until an admin trusts the
  key of that endpoint.

If you want `strict`, plan the first scans. Fetch and trust the key of each
switch first (see [Strict policy: a new device](#strict-policy-a-new-device)).

## Status of a key

The switch page, the DHCP source dialog and **Admin > SSH host keys** show
one of these states:

| Label in the web app | API `status` | Meaning |
|---|---|---|
| No key stored | `none` | NETMapper has no record for the endpoint yet. |
| Trusted | `trusted` | A key is trusted and no other key waits. |
| Key changed | `changed` | A key is trusted, and the device presented a different key. Connections are refused. |
| Not trusted yet | `unknown` | No key is trusted, and one key waits (policy `strict`, or after **Fetch key now**). Connections are refused. |

The switches table shows a **Key changed** or **Key untrusted** chip for a
switch in state `changed` or `unknown`. Click the chip to open the switch
page.

A scan or poll that the key check refused fails with one of these codes:

- `ssh_host_key_changed` - the device presented a key that differs from
  the trusted key.
- `ssh_host_key_unknown` - the policy is `strict` and no key is trusted
  for the device yet.
- `ssh_host_key_store_unavailable` - NETMapper could not read or write its
  key store, so it did not connect. Check the database and the backend
  log.

When an admin trusts or forgets the key of an endpoint, NETMapper clears
these codes on every switch and DHCP source that connects to that host and
port. The "key refused" alert then goes away. The switch keeps the status
of its last scan until the next scan.

A scan whose switches all failed has the status `failure`. A scan where
only some switches failed has the status `success`. In both cases the
`error_message` of the scan (`GET /scans/{scan_id}`) names the failed
switches, with the host key code when there is one.

## Check a fingerprint on the device

NETMapper shows the SHA256 fingerprint of a key, for example
`SHA256:aGK2MxUkgo0M/TfG+1zjchNrf5y2iwE9zl3aIkfjQBc`. Compare it with a
fingerprint that you get from the device over a path that you trust. Do not
compare it with a value that came over the same network path that
NETMapper uses.

- **On a network device:** use your vendor's command to show the SSH host
  key fingerprint. Run it on the console, or over a session that you
  already trust.
- **On a Linux or Unix host** (for example a DHCP server): run
  `ssh-keygen -lf` on the host with the public host key file of the key
  type that NETMapper shows. For example:

  ```bash
  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
  ```

- **From a trusted host on the same management network:** fetch the key
  and print its fingerprint. Replace `22` and the address with the
  endpoint that NETMapper shows:

  ```bash
  ssh-keyscan -p 22 -t ed25519 10.20.0.7 | ssh-keygen -lf -
  ```

  This helps only if the path from that host to the device is trusted.

A device can have more than one host key (for example RSA, ECDSA and
Ed25519). Compare the fingerprint of the key type that NETMapper shows.

Some devices show an MD5 fingerprint or a hex SHA256 value instead. In that
case, get the public key from the API (`public_key_openssh`, see
[Automation with the API](#automation-with-the-api)), save it to a file,
and run `ssh-keygen -E md5 -lf <file>` to print its MD5 fingerprint.

## Scan fails: the key changed

1. Open the switch page. An alert says that the SSH host key check refused
   the connection.
2. Click **Review SSH host key** in the alert. The page scrolls to the
   **SSH host key** panel.
3. Read the two fingerprints in the panel: **Stored (trusted)** and
   **Presented now**.
4. Find out why the key changed. See [Known reasons for a changed
   key](#known-reasons-for-a-changed-key).
5. Check the presented fingerprint on the device (see [Check a fingerprint
   on the device](#check-a-fingerprint-on-the-device)).
6. If the two values match, click **Trust this key**.
7. Read the fingerprint in the dialog again, then click **Trust this key**.
8. Click **Scan now** in the panel, or run a scan later. The next scan uses
   the new key. **Scan now** scans only this switch. The progress chip in
   the top bar shows the scan.

If a scan already runs, **Scan now** does not start a second one.
NETMapper shows the progress of the running scan instead. That scan may
not include this switch, so click **Scan now** again when it ends.

If the values do not match, do not trust the key. Treat it as a possible
attack, and check the network path to the device.

**Forget key** is the other option. It deletes the trusted and the pending
key of the endpoint. With `accept-new`, the next connection then trusts
whatever key the device presents. With `strict`, connections stay refused
until an admin trusts a key. Use **Trust this key** after a check when you
can: it trusts only the key that you compared.

After **Forget key**, the panel also offers **Scan now** for this switch.
With `accept-new`, that scan stores the presented key as the new trusted
key. With `strict`, the scan is refused and the panel shows the presented
key as pending, so you can check it and trust it.

If the device presents yet another key before you click trust, NETMapper
refuses the trust (HTTP 409). The panel then shows the new pending key.
Check that one.

## Strict policy: a new device

1. Add the switch with its device type. Without a device type, auto-detect
   connects and is refused (see [Add Switch: Trust and
   retry](#add-switch-trust-and-retry)).
2. Open the switch page.
3. In the **SSH host key** panel, click **Fetch key now**.
4. Click **Fetch key now** in the dialog. NETMapper connects and reads the
   key. It does not log in and sends no credentials.
5. Check the presented fingerprint on the device.
6. If the two values match, click **Trust this key** and confirm.
7. Run a scan.

**Fetch key now** never trusts a key by itself, also with `accept-new`. If
the key is not the trusted key, NETMapper stores it as pending. If the
device presents the trusted key, the panel says so. The fetch waits at most
10 seconds for each step (TCP connect, SSH banner, key exchange).

## Add Switch: Trust and retry

**Add Switch** without a device type runs auto-detect, which connects over
SSH. The key check can refuse the device: with `strict`, or when the
endpoint already has a different trusted key (for example after a
replacement). The switch is then not added. The dialog shows the endpoint, the
trusted key (if there is one) and the presented key. Users who may manage
host keys see **Trust and retry**:

1. Check the presented fingerprint on the device.
2. If the two values match, click **Trust and retry**. NETMapper trusts the
   key and submits the form again.

Other users see a request to ask an admin. In the batch import, a refused
row fails with the code in `error_code`.

## DHCP sources

The **DHCP sources** page is admin-only.

1. Open **DHCP sources**.
2. In the row of an SSH source, click the key button (tooltip **SSH host
   key**). The dialog has the same panel as the switch page.
3. Use **Trust this key**, **Forget key** or **Fetch key now** as for a
   switch.

When the key check refuses a source, the row shows a red **Host key** chip.
Click the chip, or **Review SSH host key** in its tooltip, to open the
dialog. A failed connection test of the source also offers **Review SSH
host key**.

## Admin > SSH host keys

**Admin > SSH host keys** lists every stored record: endpoint, status,
trusted key, pending key and last seen.

- Filter by **Status** (Trusted, Key changed, Not trusted yet) or by
  **Host** (exact match).
- Click the forget button of a row to forget the record.

You cannot trust a key in this list. Trust a key on the switch page or in
the DHCP source dialog, where you see the device that the key belongs to.

## Known reasons for a changed key

A changed key is not always an attack. These are common, legitimate
reasons. Check the fingerprint on the device in each case.

- **RMA or replaced device:** the new hardware has its own host key. After
  the replacement, the first scan fails with `ssh_host_key_changed`. Check
  the new key and trust it.
- **Factory reset or new key:** a reset or a manual key regeneration
  creates a new host key.
- **Firmware upgrade that changes the key type:** new firmware can add a
  key type, for example Ed25519. NETMapper stores one trusted key for each
  endpoint, of the type that the SSH client prefers in the key exchange.
  When the device starts to offer a preferred type, the presented key
  differs and the scan fails with `ssh_host_key_changed`. The panel shows
  the new key type in **Presented now**. Check that key on the device and
  trust it.
- **Address that moves between devices:** for example a VRRP address or a
  stack address that moves to another member. Each member can have its
  own key. Scan the switch by an address that stays on one device, if you
  can.

## The deprecated known-hosts file

`NETMAPPER_SSH_KNOWN_HOSTS_FILE` is deprecated in 0.2.0 and removed in
0.3.0. Host keys are kept in the database now.

While the variable is set, NETMapper imports the keys of that OpenSSH
known-hosts file at each startup, and logs a deprecation warning.

- An imported key is trusted, with the source **Imported**.
- An import never replaces a trusted key that differs. NETMapper keeps the
  database key and logs a warning.
- Hashed host names, patterns and negated names cannot be imported. They
  are skipped.
- If a host has more than one key in the file, NETMapper imports the key
  type that the SSH client prefers.

After the first startup on 0.2.0, check the imported keys in **Admin > SSH
host keys**. Then remove the variable from `.env`.

## Permissions

All changes to host keys need the permission `ssh_host_keys:manage`. That
covers trust, forget, **Fetch key now** and the list in **Admin > SSH host
keys**.

- Only the admin role has this permission by default. The operator role
  does not have it.
- Core has no custom roles. In an edition with custom roles, you can give
  the permission to a custom role.
- Users with `switches:read` see the panel on the switch page without the
  buttons. When a key waits, the panel asks them to ask an admin.
- DHCP source keys follow the DHCP source pages, which are admin-only.

Every trust, forget and fetch writes an audit row in the same transaction
as the change. The key check itself also writes audit rows. Audit actions:

| Action | When |
|---|---|
| `ssh_host_key.first_use_trusted` | `accept-new` trusted the first key of an endpoint. |
| `ssh_host_key.mismatch` | A device presented a changed key (once for each new fingerprint). |
| `ssh_host_key.unknown_refused` | `strict` refused a key that is not trusted (once for each new fingerprint). |
| `ssh_host_key.imported` | The known-hosts import trusted a key. |
| `ssh_host_key.trusted` | An admin trusted a pending key. |
| `ssh_host_key.forgotten` | An admin forgot a record. |
| `ssh_host_key.probed` | An admin fetched a key. |

## Automation with the API

| Method | Path | Permission |
|---|---|---|
| GET | `/switches/{id}/ssh-host-key` | `switches:read` |
| GET | `/dhcp/sources/{id}/ssh-host-key` | admin |
| GET | `/ssh-host-keys` (filters `status`, `host`) | `ssh_host_keys:manage` |
| POST | `/ssh-host-keys/{id}/trust` | `ssh_host_keys:manage` |
| DELETE | `/ssh-host-keys/{id}` | `ssh_host_keys:manage` |
| POST | `/switches/{id}/ssh-host-key/probe` | `ssh_host_keys:manage` |
| POST | `/dhcp/sources/{id}/ssh-host-key/probe` | `ssh_host_keys:manage` |

- The trust call must repeat the pending fingerprint that you checked, in
  `fingerprint_sha256`. It answers 409 with `code`
  `ssh_host_key_pending_changed` when the pending key is a different one.
- An API token with only the `read` scope can call the GET routes. The POST
  and DELETE routes need a token with the `write` scope; a `read` token
  gets 403. See [api/getting-started.md](../api/getting-started.md).
- A cookie session needs the CSRF header on POST and DELETE.

Request and response bodies, status codes and errors are in
[api/reference.md](../api/reference.md#ssh-host-keys).

## Related

- [configuration.md](../configuration.md#ssh-host-keys) - the policy
  setting and the environment variables.
- [operations/upgrade.md](../operations/upgrade.md#020-ssh-host-keys) -
  upgrade notes for 0.2.0.
- [troubleshooting/top-20.md](../troubleshooting/top-20.md) - "Scan fails:
  SSH host key changed or not trusted".
