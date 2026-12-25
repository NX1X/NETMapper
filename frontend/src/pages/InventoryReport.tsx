// InventoryReport - one page for an audit or a change window: the counts,
// the switch list, the last scan time and the open alerts. The Dashboard
// links here; the Print button prints it or saves it as a PDF.
//
// The page uses the same plain tables on screen as on paper, so what the
// operator sees is what prints.

import React, { useMemo, useState } from 'react';
import { Alert, Box, CircularProgress, IconButton, Tooltip, Typography } from '@mui/material';
import { ArrowBack as ArrowBackIcon } from '@mui/icons-material';
import { alertApi, deviceApi, switchApi } from '../services/api';
import { usePolling } from '../hooks/usePolling';
import { useOrganization } from '../hooks/useOrganization';
import type { AppAlert, DashboardStats, Switch } from '../types';
import { PrintButton } from '../components/print/PrintButton';
import { PrintTable } from '../components/print/PrintTable';
import { SWITCH_PRINT_COLUMNS } from '../components/print/printColumns';
import { nowText, printDateTime, type PrintColumn } from '../components/print/printUtils';
import { alertObject, alertWhy, byNewest, severityLabel } from '../utils/alertText';
import { ALERT_SEVERITIES } from '../types';

/** Rows per table, so the report stays about one page. */
const SWITCH_LIMIT = 100;
const ALERT_LIMIT = 25;

interface SummaryRow {
  label: string;
  value: string;
}

const SUMMARY_COLUMNS: PrintColumn<SummaryRow>[] = [
  { header: 'Item', value: (r) => r.label },
  { header: 'Value', value: (r) => r.value },
];

export interface InventoryReportProps {
  /** Back to the Dashboard. */
  onBack?: () => void;
}

export const InventoryReport: React.FC<InventoryReportProps> = ({ onBack }) => {
  const [generatedAt] = useState(nowText);
  const { profile } = useOrganization();
  const stats = usePolling<DashboardStats>(deviceApi.getStats, { interval: 0 });
  const switches = usePolling<Switch[]>(switchApi.getAll, { interval: 0 });
  const alerts = usePolling<AppAlert[]>(alertApi.getAll, { interval: 0 });

  const openAlerts = useMemo(
    () => (alerts.data ?? []).filter((a) => !a.is_acknowledged).sort(byNewest),
    [alerts.data],
  );

  const sortedSwitches = useMemo(
    () => [...(switches.data ?? [])].sort((a, b) => a.name.localeCompare(b.name)),
    [switches.data],
  );

  const summary = useMemo<SummaryRow[]>(() => {
    const rows: SummaryRow[] = [];
    const s = stats.data;
    if (s) {
      rows.push(
        { label: 'Devices', value: String(s.totalDevices) },
        { label: 'Active devices', value: String(s.activeDevices) },
        { label: 'Inactive devices', value: String(s.inactiveDevices) },
        { label: 'Switches (active / total)', value: `${s.activeSwitches} / ${s.totalSwitches}` },
        { label: 'Last scan', value: s.lastScanTime ? printDateTime(s.lastScanTime) : 'Never' },
      );
    }
    if (alerts.data) {
      const bySeverity = ALERT_SEVERITIES.map(
        (sev) => `${severityLabel(sev)} ${openAlerts.filter((a) => a.severity === sev).length}`,
      ).join(', ');
      rows.push({ label: 'Open alerts', value: `${openAlerts.length} (${bySeverity})` });
    }
    return rows;
  }, [stats.data, alerts.data, openAlerts]);

  const alertColumns = useMemo<PrintColumn<AppAlert>[]>(() => {
    const cols: PrintColumn<AppAlert>[] = [
      { header: 'Severity', value: (a) => severityLabel(a.severity) },
      { header: 'Title', value: (a) => a.title },
      { header: 'Object', value: (a) => alertObject(a) },
    ];
    if (openAlerts.some((a) => alertWhy(a))) {
      cols.push({ header: 'Why', value: (a) => alertWhy(a) });
    }
    cols.push({ header: 'Created', value: (a) => printDateTime(a.created_at) });
    return cols;
  }, [openAlerts]);

  const loading =
    (stats.loading && !stats.data) || (switches.loading && !switches.data) || (alerts.loading && !alerts.data);

  return (
    <Box sx={{ maxWidth: 1100 }}>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap', mb: 1 }}>
        {onBack && (
          <Tooltip title="Back to the Dashboard">
            <IconButton onClick={onBack} aria-label="Back to the Dashboard" data-no-print="true">
              <ArrowBackIcon />
            </IconButton>
          </Tooltip>
        )}
        <Typography variant="h4" component="h1" sx={{ flexGrow: 1 }}>
          Inventory report
        </Typography>
        <PrintButton label="Print report" title="Print this report or save it as a PDF" />
      </Box>
      <Typography variant="body2" sx={{ color: 'text.secondary', mb: 3 }} data-testid="report-meta">
        {profile?.name ? `${profile.name}. ` : ''}Generated {generatedAt}.
      </Typography>

      {loading && (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 4 }} data-no-print="true">
          <CircularProgress aria-label="Loading the report" />
        </Box>
      )}

      {stats.error && (
        <Alert severity="error" sx={{ mb: 2 }}>
          Could not load the device counts: {stats.error.message}
        </Alert>
      )}
      {summary.length > 0 && (
        <PrintTable
          alwaysVisible
          caption="Summary"
          columns={SUMMARY_COLUMNS}
          rows={summary}
          rowKey={(r) => r.label}
          hideCount
          data-testid="report-summary"
        />
      )}

      {switches.error ? (
        <Alert severity="error" sx={{ mb: 2 }}>
          Could not load the switches: {switches.error.message}
        </Alert>
      ) : (
        switches.data && (
          <PrintTable
            alwaysVisible
            caption="Switches"
            columns={SWITCH_PRINT_COLUMNS}
            rows={sortedSwitches}
            rowKey={(s) => s.id}
            limit={SWITCH_LIMIT}
            moreText="The Switches page lists all of them."
            emptyText="No switches configured."
            data-testid="report-switches"
          />
        )
      )}

      {alerts.error ? (
        <Alert severity="error" sx={{ mb: 2 }}>
          Could not load the alerts: {alerts.error.message}
        </Alert>
      ) : (
        alerts.data && (
          <PrintTable
            alwaysVisible
            caption="Open alerts, newest first"
            columns={alertColumns}
            rows={openAlerts}
            rowKey={(a) => a.id}
            limit={ALERT_LIMIT}
            moreText="The Alerts page lists all of them."
            emptyText="No open alerts."
            data-testid="report-alerts"
          />
        )
      )}
    </Box>
  );
};

export default InventoryReport;
