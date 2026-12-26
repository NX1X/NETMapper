# Admin - SNMP switches

NETMapper can poll a switch over SNMP instead of SSH. This page lists the
SNMP versions, the fields to fill in, and what NETMapper reads.

## Versions and device types

Pick the SNMP version as the **Device Type** of the switch.

| Device type | SNMP version | Password field | Username field |
|---|---|---|---|
| `snmpv1` | SNMPv1 | Community | Not used |
| `snmp` | SNMPv2c | Community | Not used |
| `snmpv3` | SNMPv3 | Auth key | SNMPv3 user |

Notes:

- SNMPv1 and SNMPv2c send the community in clear text. Anyone who can see
  the traffic between NETMapper and the switch can read it. Use SNMPv3 if
  the switch supports it.
- SNMPv3 uses the auth key with SHA-256 and no privacy key, so the data is
  signed but not encrypted.
- NETMapper polls UDP port 161 when the stored port is 22 (the SSH
  default). Any other port is used as it is.
- If the community is blank, NETMapper uses `public`.
- SNMP switches do not use SSH, so NETMapper does not check a host key
  for them.

Auto-detect uses SSH, so it cannot find an SNMP switch. Set the device type
yourself.

## What NETMapper reads

All walks use GETNEXT, because SNMPv1 has no GETBULK.

| Data | MIB and table |
|---|---|
| Ports, status, speed, counters | IF-MIB `ifTable` and `ifXTable` |
| MAC table with VLANs | Q-BRIDGE-MIB `dot1qTpFdbTable` |
| VLAN of each forwarding database | Q-BRIDGE-MIB `dot1qVlanFdbId` |
| MAC table without VLANs (fallback) | BRIDGE-MIB `dot1dTpFdbTable` |
| Bridge port to interface | BRIDGE-MIB `dot1dBasePortIfIndex` |
| ARP table | RFC1213-MIB `ipNetToMediaTable` |
| LLDP neighbors | LLDP-MIB `lldpRemTable` |

## VLANs in the MAC table

NETMapper walks the Q-BRIDGE-MIB MAC table first. Each row has a
forwarding database id (FdbId) and a MAC address. NETMapper finds the VLAN
of each row like this:

1. If the switch has `dot1qVlanFdbId`, NETMapper maps the FdbId to the VLAN
   that uses it.
2. If more than one VLAN uses the same FdbId (shared VLAN learning), or the
   FdbId is not in the table, the row gets no VLAN.
3. If the switch has no `dot1qVlanFdbId`, NETMapper uses the FdbId as the
   VLAN id.

NETMapper keeps rows with status `learned` or `mgmt`. If the Q-BRIDGE-MIB
table returns no such rows, NETMapper falls back to the BRIDGE-MIB MAC
table. Those rows have no VLAN.

The VLAN goes to the device inventory, the VLAN filters and the alert rules,
the same way as for SSH scanners.

## Expected to work with

SNMP support is expected to work with switches that implement IF-MIB,
BRIDGE-MIB and, for VLANs, Q-BRIDGE-MIB (IEEE 802.1Q). It was tested
against faked SNMP responses only, not against real switches.

## Mock switch

The device type `snmp_mock` returns fixed demo data, with VLANs on the MAC
entries. It never sends SNMP traffic.
