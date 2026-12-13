# GNS3 multi-vendor lab - non-containerized scanner testing

The `netmapper-lab.yml` and `netmapper-lab-simple.yml` files in this
directory drive **containerlab** for the two vendor stacks that ship as
working Linux containers (Nokia SR Linux, SONiC). Most other vendors
release their network OS as virtual-router VM files (qcow2, vmdk, ova), not
as Docker images. For those, use **GNS3**.

> **Status: proposed process.** This page describes how to test a vendor
> scanner in GNS3. The repository does not ship GNS3 project files,
> scanner recordings or a recording mode yet. Treat the steps below as a
> runbook to follow by hand.

## Proposed promotion contract

Treat a scanner module under `backend/netmapper/scanners/<vendor>.py` as
lab-verified once:

1. The vendor's network OS boots cleanly inside GNS3 (steady state, no
   crashes in the first 30 minutes).
2. The scanner connects, runs its `show` commands, and returns parsed
   device and neighbor rows that match the lab topology (right number of
   devices, right MAC/IP/VLAN, right LLDP peers).
3. The raw command output is saved as a test fixture under
   `backend/tests/fixtures/`, so unit tests can parse it without GNS3.

## Lab tool per vendor

| Vendor | Image format | Lab tool | Notes |
|---|---|---|---|
| Nokia SR Linux | Docker image (free) | containerlab | `ghcr.io/nokia/srlinux`, pinned in `netmapper-lab.yml` |
| SONiC | Docker image (free) | containerlab | `docker-sonic-vs:latest`, loaded locally |
| Cisco IOS / IOSv | qcow2 (licensed) | GNS3 | Bring your own IOSv image; Cisco's EULA forbids redistribution |
| Cisco NX-OS / NX-OSv | qcow2 (licensed) | GNS3 | Same EULA terms; NX-OSv 9000 image |
| Juniper vMX / vSRX | qcow2 / ova (free trial) | GNS3 | Juniper provides 60-day eval images |
| Aruba AOS-CX | OVA (licensed) | GNS3 | HPE / Aruba support portal; Aruba CX simulator |
| Aruba AOS-S (ProCurve) | Not freely available | none | Needs real hardware |
| HPE Comware | Not freely available | none | Needs real hardware |
| Dell OS10 | qcow2 (free eval) | GNS3 | OS10 simulator from Dell |
| Extreme EXOS | qcow2 (free eval) | GNS3 | EXOS VM from the Extreme support portal |
| Arista cEOS | Docker image (free) | containerlab or GNS3 | No Arista scanner in Core; useful as a free LLDP peer |

Firewalls are not switch scanners. Core reads ARP tables from Check Point,
Fortinet and Palo Alto firewalls over their REST APIs
(`backend/netmapper/firewall_scanners/`). MikroTik RouterOS has DHCP
providers (`backend/netmapper/dhcp_providers/`) but no switch scanner.

## GNS3 install

GNS3 needs a Linux host (or WSL2 GUI mode, or a Linux VM on Windows or
macOS) plus a GNS3 server. These notes assume the GNS3 server runs locally
on `127.0.0.1:3080` (the default).

```bash
# Ubuntu / WSL2
sudo add-apt-repository ppa:gns3/ppa
sudo apt update
sudo apt install gns3-gui gns3-server qemu-system-x86 qemu-utils

# Verify
gns3server --version
```

Get the Cisco, Juniper, Aruba, Dell and Extreme images from the vendor
support portal (free trial accounts are usually enough). Import an image in
the GNS3 GUI with `Edit -> Preferences -> QEMU VMs -> New`.

## Topology template - "five-switch hybrid"

Use one fixed topology so results are comparable across vendors:

```
              +--------------+
              |   sw-core    |  (vendor under test, scanned)
              +----+----+----+
                   |    |
        +----------+    +----------+
        |                          |
+-------+------+            +------+-------+
|  sw-edge-1   |            |  sw-edge-2   |  (Arista cEOS - free LLDP peers)
+------+-------+            +------+-------+
       |                           |
+------+------+             +------+------+
| host-vlan10 |             | host-vlan20 |  (Alpine Linux container,
| Alpine, eth0|             | Alpine, eth0|   provides MAC + IP for the
+-------------+             +-------------+   scanner to discover)
```

- The vendor under test sits at `sw-core`. NETMapper scans it.
- Two free Arista cEOS nodes at `sw-edge-*` provide LLDP peers.
- Two Alpine hosts give the scanner real devices to find in the MAC table.
- Put all four IPs in an example subnet such as `10.50.50.0/24`. The
  scanner connects through the GNS3-published management interface on
  `127.0.0.1:<port>`.

## Testing a vendor (runbook)

1. **Get the image.** Download it from the vendor support portal. Never
   commit the image to the repository; licensed images cannot be
   redistributed.
2. **Import into GNS3.** Use `Edit -> Preferences -> QEMU VMs -> New`.
   Match the RAM and disk to the vendor's GNS3 appliance file (search
   `<vendor> gns3a` on the GNS3 marketplace).
3. **Place the appliance as `sw-core`** in the five-switch template. Boot
   it and wait for LLDP advertisements on the edge nodes.
4. **Configure management access.** Set a static management IP, an SSH
   user `netmapper` with a known password, and enable SSH. Bind the GNS3
   host-port forward to the management IP.
5. **Scan it.** Add the switch in NETMapper (Switches > Add Switch) with
   the GNS3 host port and the vendor's `device_type`, then start a scan.
   Expect 2 devices (the Alpine hosts) and 2 LLDP neighbors (the edge
   switches).
6. **Save the raw output.** Capture the output of each `show` command the
   scanner runs and save it under `backend/tests/fixtures/`.
7. **Add tests.** Add a test module under `backend/tests/` that feeds the
   saved output to the scanner's parsers. Fixture-based tests run in CI
   without GNS3.
8. **Record the change** in `CHANGELOG.md`.

## Vendor-specific notes

### Cisco IOS / IOSv

- IOSv 15.7+ supports `terminal length 0`, `show mac address-table` and
  `show lldp neighbors detail`.
- IOSv on GNS3 needs `--cpu host` and at least 1 GB RAM per VM, or STP
  convergence is very slow.
- License: bring your own. CML (Cisco Modeling Labs) ships IOSv too if
  you have a CML licence.

### Cisco NX-OS / NX-OSv

- Use the NX-OSv 9000 image. It boots in 4-5 minutes, so do not set a
  timeout under 600 seconds.
- VLAN 1 is disabled by default; create VLANs 10 and 20 explicitly.

### Juniper Junos (vMX / vSRX)

- vMX is heavyweight (2 VMs: RE + PFE); vSRX is a single VM and simpler
  to test. Use vSRX unless you need MX-specific behavior.
- `show ethernet-switching table` is the equivalent of
  `show mac address-table`.

### Arista EOS / cEOS

- Free for community use. Runs as a Docker container, also inside
  containerlab. Use cEOS as the **edge** nodes in the template instead of
  buying more vendor images.

### Aruba AOS-CX

- The Aruba CX simulator (the AOS-CX virtual appliance) is downloadable
  from the HPE / Aruba support portal with a free account. It is different
  from Aruba AOS-S / ProCurve: distinct CLIs and scanner modules.

### Dell OS10

- Image: `OS10-Enterprise-10.5.x.xxx-installer-x86_64.bin` from Dell
  support. Convert it to qcow2 per Dell's OS10 simulator instructions.

### Extreme EXOS

- Extreme provides a `VirtualXOS` VM image to support portal account
  holders. It boots in about 3 minutes. The CLI is unique to Extreme (no
  Cisco-compatible alias), so the scanner has dedicated parsers.

## Not covered

- **HPE Comware** and **HPE ProCurve (AOS-S)**: no free simulator is
  publicly available. Testing needs real hardware.

## CI does not run this lab

GNS3 needs a GUI server and licensed images. CI runs only the unit tests
under `backend/tests/`. The GNS3 lab is a manual check per vendor, not a
per-PR regression test.

## Troubleshooting

- **GNS3 server not reachable:** start it with `gns3server --host 0.0.0.0`
  if the server runs in a VM and the GUI on the host.
- **VM boots but SSH is refused:** vendor images often disable SSH by
  default. Enable management access on the device before you scan.
- **LLDP neighbors empty:** wait at least 60 seconds after boot for LLDP
  advertisements to populate the local table.
