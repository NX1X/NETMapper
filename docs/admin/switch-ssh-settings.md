# Admin - SSH settings per switch

From 0.4.0, each switch has an **SSH profile**. The profile sets which
algorithms NETMapper offers when it connects to the switch, or whether it
uses Telnet instead of SSH. This page explains the three profiles and what
to do when a switch fails after the upgrade.

## The three profiles

| Profile | What NETMapper offers | Use it for |
|---|---|---|
| `strict` (default, recommended) | AES-CTR and AES-GCM ciphers. SHA2 MACs (`hmac-sha2-256`, `hmac-sha2-512` and their `-etm@openssh.com` forms). | Every switch that supports it. |
| `compat` | The full default list of the SSH library (paramiko 5.1). This adds the CBC ciphers (`aes128-cbc`, `aes192-cbc`, `aes256-cbc`, `3des-cbc`) and the MACs `hmac-sha1`, `hmac-sha1-96`, `hmac-md5` and `hmac-md5-96`. | Older switches that only offer CBC ciphers or SHA1/MD5 MACs. |
| `telnet` | No SSH. NETMapper logs in over Telnet. | Only when the switch has no usable SSH, and only on an isolated management network. |

`strict` and `compat` use the same key exchange and host key algorithms,
and the same host key check. They differ only in the ciphers and MACs.

`compat` is what every scan used before 0.4.0.

## Set the profile

1. Open **Switches**.
2. Click **Add Switch**, or the edit button of a switch.
3. Pick the profile in **SSH profile**.
4. Click **Add** or **Update**.

The switch list shows a warning chip (**Compat** or **Telnet**) on each
switch that does not use `strict`.

Through the API, send `ssh_profile` (`strict`, `compat` or `telnet`) to
`POST /switches` or `PUT /switches/{id}`. `GET /switches` returns it. The
permission is the same as for other switch changes (`switches:write`).

## Audit log

A change to `compat` or `telnet` writes the audit action
`switch.ssh_profile_change`, with the old and the new profile. A new switch
that starts on `compat` or `telnet` also writes this row, with the old
profile empty. A change back to `strict` is in the normal `switch.update`
row.

## Telnet

Telnet sends the user name, the password and all output (MAC tables, ARP
tables) in clear text. Anyone who can read the traffic can read them.
Telnet has no host key, so there is no host key check (see
[SSH host keys](ssh-host-keys.md)).

Use `telnet` only if all of these are true:

- The switch has no SSH that NETMapper can use.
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

## When a switch fails with strict

If the switch offers only algorithms that `strict` removes, the scan fails
and the switch error says:

> SSH algorithm negotiation with ... failed with the strict SSH profile.
> ... Set the switch's SSH profile to compat and scan again.

1. Edit the switch.
2. Set **SSH profile** to `compat`.
3. Run a scan.

If the switch supports newer firmware, an update is better than `compat`.

## Not supported yet

Some old switches need algorithms that the SSH library of NETMapper no
longer has at all. No profile can reach them:

- Switches that offer only SHA1 key exchange
  (`diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`,
  `diffie-hellman-group-exchange-sha1`).
- Switches that offer only `ssh-rsa` (RSA with SHA1) host keys.
- Switches that offer only DSA (`ssh-dss`) host keys.

paramiko 5.0 removed SHA1 key exchange and `ssh-rsa` with SHA1. paramiko
4.0 removed DSA. With such a switch, the scan fails with the text "The
switch offers no algorithm NETMapper supports", also with `compat`. For
these switches, use `telnet` (with the rules above) if the device type
supports it, or SNMP.
