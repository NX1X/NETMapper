// AuditLogFilterForm
//
// Controlled filter form for the audit-log export.  Accepts a value of
// AuditLogExportFilters and calls onChange with a merged update whenever any
// field changes.  The caller keeps the state; this component is purely
// presentational.

import React from 'react';
import { Button, Stack, TextField } from '@mui/material';
import type { AuditLogExportFilters } from '../types';

export interface AuditLogFilterFormProps {
  value: AuditLogExportFilters;
  onChange: (next: AuditLogExportFilters) => void;
}

export const AuditLogFilterForm: React.FC<AuditLogFilterFormProps> = ({
  value,
  onChange,
}) => {
  const update = (patch: Partial<AuditLogExportFilters>) =>
    onChange({ ...value, ...patch });

  const handleClear = () =>
    onChange({
      since: '',
      until: '',
      action: '',
      actor_username: '',
      target_type: '',
      target_id: '',
    });

  return (
    <Stack
      direction="row"
      spacing={1}
      useFlexGap
      data-testid="audit-log-filter-form"
      sx={{
        flexWrap: "wrap",
        alignItems: "flex-end"
      }}>
      <TextField
        label="Since"
        type="datetime-local"
        size="small"
        value={value.since ?? ''}
        onChange={(e) => update({ since: e.target.value })}
        sx={{ minWidth: 200 }}
        slotProps={{
          inputLabel: { shrink: true }
        }}
      />
      <TextField
        label="Until"
        type="datetime-local"
        size="small"
        value={value.until ?? ''}
        onChange={(e) => update({ until: e.target.value })}
        sx={{ minWidth: 200 }}
        slotProps={{
          inputLabel: { shrink: true }
        }}
      />
      <TextField
        label="Action"
        size="small"
        placeholder="e.g. user.login"
        value={value.action ?? ''}
        onChange={(e) => update({ action: e.target.value })}
        sx={{ minWidth: 160 }}
      />
      <TextField
        label="Actor username"
        size="small"
        placeholder="e.g. alice"
        value={value.actor_username ?? ''}
        onChange={(e) => update({ actor_username: e.target.value })}
        sx={{ minWidth: 160 }}
      />
      <TextField
        label="Target type"
        size="small"
        placeholder="e.g. switch"
        value={value.target_type ?? ''}
        onChange={(e) => update({ target_type: e.target.value })}
        sx={{ minWidth: 140 }}
      />
      <TextField
        label="Target ID"
        size="small"
        placeholder="e.g. 42"
        value={value.target_id ?? ''}
        onChange={(e) => update({ target_id: e.target.value })}
        sx={{ minWidth: 120 }}
      />
      <Button size="small" onClick={handleClear}>
        Clear
      </Button>
    </Stack>
  );
};
