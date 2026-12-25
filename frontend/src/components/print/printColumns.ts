// Columns of the printed tables (components/print/PrintTable), one set per
// list. Every cell is plain text: words for states, absolute dates, and
// mono for MAC, IP and port names.

import type { Device, Neighbor, PortEntry, Switch, EntityStatus } from '../../types';
import { STATUS_LABEL as HOST_KEY_LABEL } from '../../utils/sshHostKey';
import { printDateTime, type PrintColumn } from './printUtils';

const ENTITY_STATUS: Record<EntityStatus, string> = {
  online: 'Online',
  warning: 'Warning',
  offline: 'Offline',
  unknown: 'Unknown',
};

export function entityStatusLabel(status: EntityStatus | null | undefined): string {
  return ENTITY_STATUS[status ?? 'unknown'] ?? 'Unknown';
}

export const SWITCH_PRINT_COLUMNS: PrintColumn<Switch>[] = [
  { header: 'Name', value: (s) => s.name },
  { header: 'IP address', value: (s) => s.ip_address, mono: true },
  { header: 'Type', value: (s) => s.device_type ?? 'Auto-detect pending' },
  { header: 'Status', value: (s) => entityStatusLabel(s.status) },
  { header: 'Enabled', value: (s) => (s.is_active ? 'Yes' : 'No') },
  {
    header: 'Host key',
    value: (s) => (s.ssh_host_key_status ? HOST_KEY_LABEL[s.ssh_host_key_status] : null),
  },
  { header: 'Last scan', value: (s) => (s.last_scan ? printDateTime(s.last_scan) : 'Never') },
];

export const DEVICE_PRINT_COLUMNS: PrintColumn<Device>[] = [
  { header: 'MAC address', value: (d) => d.mac_address, mono: true },
  { header: 'IP address', value: (d) => d.ip_address, mono: true },
  { header: 'Hostname', value: (d) => d.hostname },
  { header: 'Vendor', value: (d) => d.vendor_label || d.vendor },
  { header: 'OS', value: (d) => d.os_label || d.os_family },
  { header: 'VLAN', value: (d) => d.vlan },
  { header: 'Port', value: (d) => d.port, mono: true },
  { header: 'Status', value: (d) => entityStatusLabel(d.status) },
  { header: 'Last seen', value: (d) => printDateTime(d.last_seen) },
];

function speed(mbps: number | null): string {
  if (mbps === null || mbps === 0) return '-';
  return mbps >= 1000 ? `${mbps / 1000} Gbps` : `${mbps} Mbps`;
}

export const PORT_PRINT_COLUMNS: PrintColumn<PortEntry>[] = [
  { header: 'Index', value: (p) => p.if_index },
  { header: 'Name', value: (p) => p.name, mono: true },
  { header: 'Oper', value: (p) => p.oper_status },
  { header: 'Admin', value: (p) => p.admin_status },
  { header: 'Speed', value: (p) => speed(p.speed_mbps) },
  { header: 'MAC', value: (p) => p.mac, mono: true },
  { header: 'Alias', value: (p) => p.alias },
  { header: 'In errors', value: (p) => p.in_errors },
  { header: 'Out errors', value: (p) => p.out_errors },
];

export const NEIGHBOR_PRINT_COLUMNS: PrintColumn<Neighbor>[] = [
  { header: 'Local port', value: (n) => n.local_port, mono: true },
  { header: 'Neighbor', value: (n) => n.neighbor_device },
  { header: 'Neighbor port', value: (n) => n.neighbor_port, mono: true },
  { header: 'Neighbor IP', value: (n) => n.neighbor_ip, mono: true },
  { header: 'Platform', value: (n) => n.neighbor_platform },
  { header: 'Last seen', value: (n) => printDateTime(n.last_seen) },
];
