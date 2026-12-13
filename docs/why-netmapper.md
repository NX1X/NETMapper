# Why NETMapper

This page compares NETMapper to the tools most commonly considered for the
same job. The comparison is honest - NETMapper is a good fit for some
environments and a bad fit for others.

---

## Feature comparison

| Feature | NETMapper | LibreNMS | Observium | NetBox | PRTG |
|---------|-----------|----------|-----------|--------|------|
| License | AGPL-3.0 (Core) | GPL-3.0 | Proprietary (free/paid tiers) | Apache-2.0 | Proprietary |
| Hosted SaaS | No | No | No | No | Yes |
| Self-hosted | Yes | Yes | Yes | Yes | Yes |
| SSH-driven MAC/ARP discovery | Yes | No (SNMP primary) | No (SNMP primary) | No (DCIM, not active scanner) | No |
| LLDP/CDP topology | Yes | Yes | Yes | No | Partial (via sensors) |
| DHCP lease correlation | Yes | No | No | No (manual IPAM) | No |
| AI assistant (chat + tool-use) | Yes | No | No | No | No |
| Audit log | Yes | Partial | No | Yes | No |
| Multi-tenant | No | Yes | Yes | Yes | Yes |
| SNMP polling | Partial (SNMP scanner for MAC/ARP/LLDP, no graphs) | Yes | Yes | No | Yes |
| Bandwidth graphs | No | Yes | Yes | No | Yes |
| Full DCIM (racks, cables, IPs) | No | No | No | Yes | No |
| REST API | Yes | Yes | Yes | Yes | Yes |
| Prometheus metrics | Yes | Yes | No | No | No |
| 2FA TOTP | Yes | Yes | No | Yes | No |
| Docker Compose install | Yes | Partial | No | Yes | Yes |
| Helm chart | Beta | No | No | Yes | No |
| Active maintenance | Yes | Yes | Slow | Yes | Yes |

"SSH-driven MAC/ARP discovery" means the tool SSHes into switches and reads
MAC/ARP/LLDP tables directly. "SNMP primary" means the tool uses SNMP polling
as its main discovery mechanism, which requires SNMP to be configured on every
device.

---

## When to use NETMapper

NETMapper is a good fit if:

- You manage a medium-sized campus or branch network (10-2000 switches) and
  want to know what devices are connected to which ports, when they appeared,
  and when they disappeared.
- You prefer SSH-driven discovery over SNMP (simpler config, works on devices
  where SNMP is disabled or misconfigured).
- You want DHCP lease correlation so each device row includes its current
  hostname and IP from the DHCP server, not just the MAC from the switch.
- You want alert rules that fire on device events (new device, missing device,
  unexpected vendor, unexpected VLAN) delivered via email, Slack, Teams,
  webhook, Telegram, Discord, Mattermost, PagerDuty or OpsGenie.
- You want an AI assistant that can answer natural-language questions about
  your inventory ("how many Cisco devices are on VLAN 100?") without leaving
  your self-hosted environment.
- You want free software. NETMapper Core is AGPL-3.0: use it, modify it and
  self-host it, including commercially. See [LICENSE](../LICENSE).
- You want a lightweight deployment (three Docker containers, roughly 2 GB
  RAM, no Elasticsearch, no Kafka, no Redis in the initial release).

---

## When NOT to use NETMapper

NETMapper is not a good fit if:

- You need SNMP polling for bandwidth graphs, interface counters, CPU/memory
  utilization, or SLA tracking. LibreNMS or PRTG is a better fit.
- You need full DCIM functionality: rack management, cable tracking, IP address
  management (IPAM), structured data center modeling. NetBox is the right tool.
- You need multi-tenant support (one NETMapper instance serving multiple
  independent organizations with data isolation). NETMapper is single-tenant
  by design.
- You manage more than 2000 switches and need sub-minute scan cycles. NETMapper
  is designed for homelabs, small businesses and the enterprise edge, not telco-scale or large
  hyperscale data centers.
- You need a fully managed SaaS product with a support contract, uptime SLA,
  and no self-hosting burden. Consider PRTG Cloud or LibreNMS Cloud.
- You are in a regulated environment that requires a formal CVE-free audit
  before deployment. NETMapper is pre-1.0 and the external security audit is
  deferred to 1.0 stable (see ROADMAP.md).

---

## NETMapper vs LibreNMS

LibreNMS is the closest open-source alternative in terms of scope. The key
differences:

- LibreNMS uses SNMP as its primary discovery protocol and builds most of its
  topology and inventory data from SNMP MIBs. NETMapper uses SSH and reads
  MAC/ARP/LLDP tables directly. SSH discovery works on switches where SNMP is
  disabled and does not require SNMP community strings.
- LibreNMS has a much larger vendor support matrix, a mature alerting engine,
  bandwidth graphs, and a large community. NETMapper is newer and has a
  smaller feature set.
- LibreNMS is GPL-3.0. NETMapper Core is AGPL-3.0, also copyleft, with the
  network-use clause.
- NETMapper adds DHCP lease correlation and an AI assistant that LibreNMS
  does not have.

---

## NETMapper vs NetBox

NetBox is a DCIM (Data Center Infrastructure Management) tool, not a network
scanner. It models your intended infrastructure (which device goes in which
rack slot, which cables connect which interfaces) and can optionally run
automation against it. It does not SSH into switches and discover what devices
are actually connected.

NETMapper and NetBox are complementary, not competing. A common pattern is to
use NetBox as the source of truth for intended infrastructure and NETMapper for
discovered operational state.

---

## NETMapper vs Observium

Observium is proprietary, community-edition-only for non-paying users, and
primarily SNMP-driven. Its maintenance pace has slowed noticeably since 2022.
It offers bandwidth graphs and a polished UI. NETMapper Core is free software
(AGPL-3.0) and actively developed.
