# Admin - SSH settings per switch

From 0.4.0, each switch has an **SSH profile**. The profile sets which
algorithms NETMapper offers when it connects to the switch, or whether it
uses Telnet instead of SSH. An admin also sets a **default SSH profile**
for all switches. This page explains the profiles, the default, the bulk
change, and what to do when a switch fails.

## The profiles

| Profile | What NETMapper offers | Use it for |
|---|---|---|
| `default` (new switches) | The profile of the global default (see below). `strict` unless an admin changed it. | Most switches. |
| `strict` (recommended) | AES-CTR and AES-GCM ciphers. SHA2 MACs (`hmac-sha2-256`, `hmac-sha2-512` and their `-etm@openssh.com` forms). | Every switch that supports it. |
| `compat` | The full default list of the SSH library (paramiko 5.1). This adds the CBC ciphers (`aes128-cbc`, `aes192-cbc`, `aes256-cbc`, `3des-cbc`) and the MACs `hmac-sha1`, `hmac-sha1-96`, `hmac-md5` and `hmac-md5-96`. | Older switches that only offer CBC ciphers or SHA1/MD5 MACs. |
| `legacy` | A second SSH library (asyncssh 2.24). Its default list, plus SHA-1 key exchange (`diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`, `diffie-hellman-group-exchange-sha1`), `ssh-rsa` (SHA-1) and `ssh-dss` (DSA) host keys, the CBC ciphers and `hmac-sha1`, `hmac-sha1-96`. | Very old switches that offer nothing else. |
| `telnet` | No SSH. NETMapper logs in over Telnet. | Only when the switch has no usable SSH, and only on an isolated management network. |

`strict` and `compat` use the same key exchange and host key algorithms,
and the same host key check. They differ only in the ciphers and MACs.

`compat` is what every scan used before 0.4.0.

## Set the profile of one switch

1. Open **Switches**.
2. Click **Add Switch**, or the edit button of a switch.
3. Pick the profile in **SSH profile**. The first option shows the global
   default, for example **Default (strict)**.
4. Click **Add** or **Update**.

The switch list shows a warning chip (**Compat**, **Legacy** or
**Telnet**) on each switch whose profile in force is not `strict`. For a
switch on `default`, the chip follows the global default.

Through the API, send `ssh_profile` (`default`, `strict`, `compat`,
`legacy` or `telnet`) to `POST /switches` or `PUT /switches/{id}`. A new
switch without `ssh_profile` gets `default`. `GET /switches` returns
`ssh_profile` (the stored value) and `ssh_profile_effective` (the profile a
scan uses now). The permission is the same as for other switch changes
(`switches:write`).

## Default SSH profile for all switches

Some networks have dozens of old switches. Instead of setting each one, an
admin sets the default:

1. Open **Settings**, then **Advanced**.
2. In **Security**, set **Default SSH profile for switches** to `strict`,
   `compat` or `legacy`.
3. Click **Save**. For `compat` and `legacy` a dialog shows the risk.
   Confirm it.

Rules:

- The default applies to every switch whose profile is `default`. A switch
  with its own profile keeps it.
- The default is `strict` until an admin changes it.
- Telnet is not offered as a default. Set Telnet per switch.
- With the default `legacy`, a switch whose device type has no legacy
  support (see below) uses `compat`.
- The environment variable `NETMAPPER_SSH_PROFILE_DEFAULT` gives the start
  value. A value saved in the UI wins, as for other settings.
- Only admins can change it. `GET /switches/ssh-profile` returns the value
  in force to every user with `switches:read`.

## Set the profile of many switches

1. Open **Switches**.
2. Select the switches with the check boxes.
3. Click **Set SSH profile** in the bar above the list.
4. Pick the new profile and click **Apply**.

Rules:

- Telnet cannot be set in bulk. It changes the port and may need the
  password again, so set it per switch.
- With `legacy`, every selected switch must have a device type with legacy
  support. Otherwise nothing changes and the dialog names the switches.
- A switch that leaves `telnet` on port 23 moves to port 22.

Through the API: `POST /switches/ssh-profile` with
`{"switch_ids": [1, 2], "ssh_profile": "compat"}` (at most 1000 ids,
`switches:write`). The answer lists the `updated`, `unchanged` and
`not_found` ids.

## Audit log

- A change of one switch to `compat`, `legacy` or `telnet` writes the
  audit action `switch.ssh_profile_change`, with the old and the new
  profile. A new switch that starts on one of these also writes this row,
  with the old profile empty. A change back to `strict` or `default` is in
  the normal `switch.update` row.
- The bulk change writes one `switch.ssh_profile_change` row for each
  switch whose profile changed, in any direction, with `bulk: true`.
- A change of the default writes `settings.update`, as every setting does.
  A change to `compat` or `legacy` also writes
  `settings.ssh_profile_default_change`, with the old and the new value.

## Legacy

`legacy` makes NETMapper connect with asyncssh instead of netmiko and
paramiko. paramiko 5.0 removed SHA-1 key exchange and `ssh-rsa` with SHA-1,
and paramiko 4.0 removed DSA, so the normal SSH library cannot reach these
switches at all.

The risk: SHA-1 key exchange, `ssh-rsa` (SHA-1) and DSA keys (usually 1024
bits) are weak. An attacker on the network path between NETMapper and the
switch has a better chance to break or take over the session, and with it
the switch password. Use `legacy` only for switches that offer nothing
else, on a management network, with a read-only account.

What stays the same:

- The algorithms are added for that one connection only. Every other
  connection keeps its own list.
- The host key check is the same as for every SSH connection: the same key
  store and the same policy (`accept-new` or `strict`, see
  [SSH host keys](ssh-host-keys.md)). The check runs before login, so a
  refused switch never receives the password. **Fetch host key** on the
  switch page also uses the legacy algorithms for such a switch.
- Every connection has a connect timeout, a login timeout and a timeout for
  each command.

Rules for `legacy`:

- It works only for these device types: HP ProCurve, Aruba AOS-Switch, HP
  Comware, Cisco IOS, Extreme EXOS and Juniper JunOS. Other device types
  get HTTP 422.
- It needs a device type. Auto-detect does not work with `legacy`.
- Only password and SSH key logins are supported, as for other profiles.

## Telnet

Telnet sends the user name, the password and all output (MAC tables, ARP
tables) in clear text. Anyone who can read the traffic can read them.
Telnet has no host key, so there is no host key check (see
[SSH host keys](ssh-host-keys.md)).

Use `telnet` only if all of these are true:

- The switch has no SSH that NETMapper can use, also not with `legacy`.
- The switch is on a separate management network or VLAN.
- The switch account is read-only.
- The switch allows Telnet only from the NETMapper host (an ACL).

Rules for `telnet`:

- It works only for device types with a Telnet driver: HP Comware, HP
  ProCurve, Aruba AOS, Cisco IOS, Cisco NX-OS, Juniper JunOS and Extreme
  EXOS. Other device types get HTTP 422.
- It needs a device type. Auto-detect uses SSH, so it does not work with
  `telnet`.
- When you leave the port empty, or it is 22, the port becomes 23. When you
  change from `telnet` back to an SSH profile and the port is 23, it
  becomes 22.
- A user who is not an admin must enter the switch password (or SSH key)
  again to change a switch to `telnet`. The stored password then goes over
  the network in clear text.

## When a switch fails

If the switch offers only algorithms that the profile does not allow, the
scan fails with a hint in the switch error.

With `strict`:

> SSH algorithm negotiation with ... failed with the strict SSH profile.
> ... Set the switch's SSH profile to compat and scan again.

With `compat`:

> SSH algorithm negotiation with ... failed with the compat SSH profile.
> ... Set the switch's SSH profile to legacy and scan again.

1. Edit the switch.
2. Set **SSH profile** to the profile the hint names.
3. Run a scan.

If `legacy` also fails, the switch offers no algorithm NETMapper supports.
Use `telnet` (with the rules above) if the device type supports it, or
SNMP. If the switch supports newer firmware, an update is better than any
weaker profile.
