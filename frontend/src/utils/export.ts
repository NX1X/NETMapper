// Export utilities for devices data.
//
// CSV-only (RFC 4180). The previous `xlsx` dependency was dropped to
// shrink Dependabot exposure - the SheetJS / xlsx package has a long
// history of prototype-pollution + ReDoS advisories that the React
// ecosystem mostly cannot patch out. Spreadsheets open CSV natively.

import type { Device } from '../types';

// RFC 4180 field escaping: wrap in double quotes when the field
// contains a comma, double quote, CR or LF; double-up any embedded
// quotes. Rows are joined with CRLF.
export const escapeCsvField = (value: unknown): string => {
  if (value === null || value === undefined) return '';
  const s = String(value);
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
};

export const toCsv = (
  headers: readonly string[],
  rows: readonly (readonly unknown[])[]
): string => {
  const headerLine = headers.map(escapeCsvField).join(',');
  const bodyLines = rows.map((row) => row.map(escapeCsvField).join(','));
  return [headerLine, ...bodyLines].join('\r\n');
};

const triggerDownload = (csv: string, filename: string): void => {
  // Prepend the UTF-8 BOM so Excel on Windows auto-detects encoding
  // and renders non-ASCII (vendor names, hostnames) correctly.
  const blob = new Blob(['﻿', csv], {
    type: 'text/csv;charset=utf-8;',
  });
  const link = document.createElement('a');
  const url = URL.createObjectURL(blob);

  link.setAttribute('href', url);
  link.setAttribute('download', filename);
  link.style.visibility = 'hidden';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
};

const DEVICE_HEADERS = [
  'MAC Address',
  'IP Address',
  'Vendor',
  'Hostname',
  'Port',
  'VLAN',
  'Device Type',
  'OS Type',
  'OS Version',
  'Model',
  'First Seen',
  'Last Seen',
  'Active',
] as const;

const deviceToRow = (device: Device): unknown[] => [
  device.mac_address,
  device.ip_address || '',
  device.vendor || '',
  device.hostname || '',
  device.port || '',
  device.vlan || '',
  device.device_type || '',
  device.os_type || '',
  device.os_version || '',
  device.model || '',
  device.first_seen,
  device.last_seen,
  device.is_active ? 'Yes' : 'No',
];

export const exportToCSV = (
  devices: Device[],
  filename: string = 'devices.csv'
): void => {
  const csv = toCsv(DEVICE_HEADERS, devices.map(deviceToRow));
  triggerDownload(csv, filename);
};
