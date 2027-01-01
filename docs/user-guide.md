# User guide

One short section for each page of the web app. The "?" next to a page
title opens a summary and links to the matching section here.

These guides ship inside the app, so they match the version you run, also
without internet access. The "Open online" link on a guide opens the same
file on GitHub.

## Dashboard

The Dashboard shows an overview of the network from the last scans. It shows
the device counts, a vendor chart, an operating system chart, devices per
VLAN and the time of the last scan.

- Select **Start Scan** to scan all active switches now. The progress chip
  in the top bar shows the scan, also when you open another page.
- Select **Customize** to show or hide widgets. Drag a widget to change the
  order. **Reset layout** restores the default order.
- The setup card at the top lists the first steps until they are done.

A scan that never finishes: see
[Scan never finishes](troubleshooting/top-20.md#2-scan-never-finishes-stuck-pending).

## Switches

The Switches page lists the switches that NETMapper logs in to over SSH.
Each scan reads the MAC table, the ARP table and the LLDP or CDP neighbors
of every active switch.

- Select **Add Switch** to add one switch. Give the address, the vendor
  type and the login: a password or an SSH key.
- Select **Import switches** to add many switches from a CSV, JSON or YAML
  file.
- Select a switch name to open its detail page.
- Select the check boxes of some switches, then select **Scan selected** to
  scan only those switches. Disabled switches are skipped. The progress chip
  in the top bar shows the scan. Only one scan runs at a time. The check
  boxes need the `switches:write` permission, the button `scan:trigger`.
- A scan of some switches does not change the other switches or their
  devices. A device goes offline only when a switch that was scanned
  successfully no longer sees it.
- NETMapper checks the SSH host key of a switch before it sends the login.
  A "Key changed" or "Key untrusted" chip means the scan of that switch was
  stopped. See [SSH host keys](admin/ssh-host-keys.md).

Credentials are stored encrypted. The first switch is also part of
[First-time setup](admin/first-time-setup.md#4-add-the-first-switch).

### Model and firmware

The second line of the **Device Type** cell shows the model and firmware
that the last successful scan read from the switch. "Model and firmware not
read yet" means no scan has read them so far.

- SSH switches: the scan runs the vendor's version command, for example
  `show version` (Cisco IOS and IOS-XE, NX-OS, Junos, Dell OS10, SR Linux,
  SONiC), `display version` (Comware), `show system` (AOS-CX), `show system`
  and `show modules` (AOS-S and ProCurve) or `show switch` (EXOS).
- SNMP switches: the scan reads the SNMP system description (sysDescr) and
  takes the model and firmware from it. This is best effort, because every
  vendor writes this text differently. The switch detail page shows the raw
  text next to the parsed values.
- A value the scan cannot read keeps the value that is stored.

## Switch detail

The detail page shows one switch: its health, its ports and what it learned
in the last scans.

- The top card shows the model and firmware. For an SNMP switch it also
  shows the SNMP system description.
- **Ports** lists every port with its state. **Port History** and
  **Per-port traffic** show changes over time.
- **Related views** opens the MAC table and the LLDP neighbors of this
  switch. The **Software** column of the Neighbors page shows the software
  version a neighbor advertises over LLDP, when the switch reports it. See
  [Neighbor platform and software](#neighbor-platform-and-software).
- The SSH host key panel shows the trusted key. When a key changed, compare
  the fingerprint with the device before you trust it.
- **Edit credentials** opens the switch settings on the Switches page.
  **Run port scan** starts a scan of this switch only. After you trust or
  forget a host key, **Scan now** in the SSH host key panel also scans only
  this switch. The progress chip in the top bar shows both.

### Neighbor platform and software

Most network devices send their system description in LLDP. NETMapper takes
the **Platform** (model) and **Software** (version) of a neighbor from this
text. This is best effort, because every vendor writes the text differently.

- If no model can be read, **Platform** shows the system description itself.
- If no version can be read, **Software** stays empty.
- An LLDP-MED software revision wins over the system description (SONiC).

Which scans fill these columns today:

| Switch type | Source |
|---|---|
| SNMP (v1, v2c, v3) | LLDP-MIB `lldpRemSysDesc` of each remote entry |
| SONiC | `lldpcli show neighbors` system description, or LLDP-MED |
| HPE Comware | `display lldp neighbor-information` system description |
| Other SSH types | The system description in the LLDP command of the scanner, see [Which scanners collect LLDP](#which-scanners-collect-lldp) |

## Devices

The Devices page lists every device that the scans found: MAC address, IP
address, hostname, vendor, switch port, VLAN and first and last seen times.

- Search by MAC, IP, vendor, hostname, port or VLAN. Filter by status or by
  tag.
- Select devices to tag them in bulk or to run a bulk action.
- Open the history of a device to see when it was new, moved to another
  port, changed its IP address, or went offline and online.
- Export the list to a CSV file.
- **Re-classify** sets the device kind again from the vendor and OS data.
- The **OS Version** column is hidden by default. Show it from the column
  menu. It is filled only from passive data: the LLDP-MED software revision
  that a device (for example an IP phone) sends to its switch. Today only
  the SONiC scanner reads LLDP-MED. NETMapper does not probe end devices.

A slow list with many devices: see
[Devices grid is slow](troubleshooting/top-20.md#19-devices-grid-is-slow-with-a-large-inventory).

## Topology

The Topology page draws the network as a graph from the LLDP and CDP
neighbor data of the scans. Each managed switch is a node. Each link between
two neighbors is an edge, with the port names.

- Point at a node name to see the model and firmware of a switch, or the
  platform and software of a neighbor. Select a switch to see them in the
  side panel.
- Drag a node to move it. **Reset layout** restores the tree layout.
- Search by name or filter by VLAN.
- A heatmap colors the links by use, errors, last seen time or VLAN.
- **Trace path** finds the layer 2 path between two switches.
- Export the graph as SVG, or copy it as a Mermaid diagram.

A link to another managed switch is drawn when the neighbor sends a
management IPv4 address that matches the address of that switch. Without
it, the neighbor shows as an external node.

### Which scanners collect LLDP

Every scanner type reads LLDP neighbors. For each neighbor it keeps the local
port, the remote name (or chassis ID), the remote port, the management
address and the capabilities. The platform and software come from the
system description. The SSH scanners send these commands:

| Switch type | Command | Status |
|---|---|---|
| Cisco IOS / IOS-XE | `show lldp neighbors detail` | Expected to work with |
| Cisco NX-OS | `show lldp neighbors detail` | Expected to work with |
| Juniper Junos | `show lldp neighbors`, then `show lldp neighbors interface <port>` for each port with a neighbor (at most 64 ports) | Expected to work with |
| Aruba AOS-CX | `show lldp neighbor-info detail` | Expected to work with |
| Aruba AOS-Switch, HP ProCurve | `show lldp info remote-device`, then `show lldp info remote-device <ports>` (16 ports per command) | Expected to work with |
| Dell OS10 | `show lldp neighbors detail` | Expected to work with |
| Extreme EXOS | `show lldp neighbors detailed` | Expected to work with |
| HPE Comware | `display lldp neighbor-information` | Expected to work with |
| Nokia SR Linux | `show system lldp neighbor` | Verified in lab |
| SONiC | `lldpcli show neighbors` | Verified in lab |

"Expected to work with" means that the parser is tested with sample output
in the documented vendor format, not on a real switch yet. LLDP must be on
at the switch. If the command fails, the scan goes on without neighbors.
CDP is not read.

An empty graph: see
[Topology page renders no nodes](troubleshooting/top-20.md#18-topology-page-renders-no-nodes).

## Statistics

The Statistics page shows read-only figures for the last 14 days. It reads
them from the live database and updates every 30 seconds.

- **Inventory**: device counts, device churn per day, top vendors and
  operating system families.
- **Switches**: the health of each switch.
- **Alerts**: alerts per day, by severity and by type, and the mean time to
  acknowledge.

## Compare Scans

The Compare Scans page (`#/scan-diff`) shows what changed between two scans.
Pick **Scan A** and **Scan B**. The page then lists the added, removed and
moved devices, and counts the unchanged devices.

- **Switches covered** shows which switches each scan looked at. A full scan
  shows **All switches**. A scan of some switches shows their names.
- A scan of some switches does not look at the other switches. A device on a
  switch outside one of the two scans is not listed as added or removed. A
  note counts these devices, for example "4 devices on switches outside one
  of the scans are left out".

## Alerts

The Alerts page lists the alerts that the alert rules raised, for example a
new device or a missing device.

- Filter by severity or search the alert text.
- **Acknowledge** an alert when someone handles it. Delete alerts you do not
  need.
- The deliveries link of an alert shows each send to a notification channel
  and its result.

Rules and channels are set in [Alerting settings](#alerting-settings).

## Schedules

Scan schedules run scans without a person. A schedule covers one switch or
all switches, and repeats after a fixed interval. The shortest interval is
60 seconds.

- Create a schedule, then turn it on or off without deleting it.
- Edit the interval or delete a schedule that you no longer need.
- Only users with the permission to change schedules can save them.

See also [First-time setup](admin/first-time-setup.md#6-configure-scan-schedules-optional).

## Alerting settings

Alerting settings hold the notification channels and the alert rules. A
rule decides when NETMapper raises an alert. A channel decides where the
alert goes.

- Channels: email (SMTP), Slack, Teams, webhook, Telegram and others. Each
  channel can have quiet hours. Use **Send test** to check a channel.
- Rules: start from a template or pick a type from the list. Each rule can
  wait between alerts (throttling) and sends to the channels you select.
- NETMapper checks the rules after every scan. Device offline rules with
  `minutes_offline` are also checked once a minute.
- Supported types: new device, device offline, device back online, device
  moved to another switch, device moved to another port, IP address changed,
  scan failed, switch unreachable and stored credentials that do not decrypt.
- A new device rule does not fire on the first successful scan of a switch.
  On that scan every device on the switch is new. This also holds for a
  switch that a scan covers for the first time: a switch added later, or a
  switch left out of the first scan. A device that is new on a switch with
  an earlier successful scan still fires.
- Conditions narrow a rule: `vlans`, `switch_ids`, `vendor` and, for offline
  devices, `minutes_offline`. See [Alert rules](alerts.md#alert-rules).
- A rule with a type that NETMapper does not support never fires. The rules
  table marks it **Never fires**.
- A webhook can sign each message with a secret. See
  [Generic Webhook Integration](integrations/webhooks.md).

## DHCP sources

DHCP sources connect NETMapper to DHCP servers, for example Kea or Windows
DHCP. NETMapper reads the leases and adds hostnames and IP addresses to the
devices that the scans found.

- Add a source with its address and login. The test button checks the
  connection.
- The refresh button reads the leases now.
- Turn a source off, or delete it.
- An SSH source checks the host key, as a switch does. See
  [DHCP sources and host keys](admin/ssh-host-keys.md#dhcp-sources).

A failed test: see
[DHCP source test-connection fails](troubleshooting/top-20.md#3-dhcp-source-test-connection-fails).

## SSH host keys

Every SSH device has a host key that proves who it is. NETMapper keeps one
trusted key for each host and port. If the key changes, NETMapper stops
before the login, so no password goes to a different device.

Admin > SSH host keys lists every stored key with its status. **Forget**
removes a key, so the next scan treats the device as new. To trust a pending
key, open the switch or the DHCP source that it belongs to.

The full guide: [SSH host keys](admin/ssh-host-keys.md).

## Admin console

The Admin console is for administrators only.

- **Users**: add users, reset passwords and force a password change.
- **Roles** and **Permissions**: decide what each role can see and change.
- **Audit Log**: every change and privileged action, with who and when.
- **System**: the version and the state of the server.
- **Firewall / ARP**, **Maintenance Windows** and **SSH host keys**: more
  settings for scans and alerts.

## Advanced settings

Advanced settings hold the operating values of the server, for example
scan cooldowns, rate limits, retention and the session lifetime. A value in
the `.env` file is the start value. A value saved here wins over it.

- Save sends only the changed fields. The server applies all of them or
  none.
- **Use .env value** removes the saved value.
- With `NETMAPPER_SETTINGS_ENV_LOCK` on, the `.env` value wins and the field
  is read-only.
- The metrics token is write-only: the page shows only whether it is set.

All variables: [Configuration](configuration.md).

## Updates

**Settings > Updates** shows admins whether a newer NETMapper release
exists. The **Update available** chip in the top bar opens it too.

- The page shows the running and the latest version, the release date, the
  release notes and a link to the release on GitHub.
- A red warning appears when the release has Breaking upgrade notes.
- If you skip versions, the page lists them. Read the notes of each one.
- The upgrade steps show the four `release.env` values to copy for
  `scripts/upgrade.sh`.
- **Check now** runs the check again, at most once per minute.

NETMapper does not run the upgrade itself. You run it on the server. A
one-click update is planned for a later version. Steps:
[Update from the UI](operations/upgrade.md#update-from-the-ui).

## Network tools

The network tools run DNS lookup, ping, traceroute, port scan and an MTU
probe from the NETMapper server. The results show the network path from the
server, not from your browser.

- A run continues in the background. Its result appears in **Recent runs**,
  also after you open another page.
- The tools need the `tools:run` permission (admin and operator by default).

## Print and PDF

Print a page for an audit or a change window, or save it as a PDF from the
browser's print dialog. No extra software is needed.

- Pages that print well: Dashboard, Switches, Switch detail, Devices, Alerts
  and the inventory report.
- To print, select **Print** on the page, or press Ctrl+P (Cmd+P on a Mac).
  To get a PDF, pick "Save as PDF" as the printer.
- Inventory report: on the Dashboard, select **Inventory report**. The page
  shows the counts, the switch list, the last scan time and the open alerts.
  Select **Print report**. It lists at most 100 switches and 25 open alerts,
  so it stays about one page.
- Switches, Devices and Alerts print every row of the current filter, not
  only the visible page. The caption names the filter. A list prints at most
  2,000 rows; a note says how many rows were left out.
- Switch detail prints the details, the SSH host key, all ports and the
  LLDP/CDP neighbors of the switch.
- Paper is black on white, also in dark mode. The side menu, the top bar,
  buttons, the accessibility widget and the back-to-top button are left
  out. Table headers repeat on each page and a row never splits across
  pages. Link addresses are not printed.
- The last line says "NETMapper <version>, printed <date>", and the
  organisation name if one is set.
