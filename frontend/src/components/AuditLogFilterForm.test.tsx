// Unit tests for AuditLogFilterForm.
//
// Coverage:
//   1. Renders all six filter fields and the Clear button.
//   2. Typing in a field calls onChange with the merged shape (stateful wrapper
//      used so the controlled input sees all accumulated keystrokes).
//   3. Clear button calls onChange with all fields reset to empty strings.

import React, { useState } from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AuditLogFilterForm } from './AuditLogFilterForm';
import type { AuditLogExportFilters } from '../types';

afterEach(() => {
  vi.clearAllMocks();
});

const empty: AuditLogExportFilters = {
  since: '',
  until: '',
  action: '',
  actor_username: '',
  target_type: '',
  target_id: '',
};

// Stateful wrapper so the controlled inputs see all accumulated keystrokes.
function StatefulForm({
  initial = empty,
  onChangeSpy,
}: {
  initial?: AuditLogExportFilters;
  onChangeSpy?: (next: AuditLogExportFilters) => void;
}) {
  const [value, setValue] = useState<AuditLogExportFilters>(initial);
  const handleChange = (next: AuditLogExportFilters) => {
    setValue(next);
    onChangeSpy?.(next);
  };
  return <AuditLogFilterForm value={value} onChange={handleChange} />;
}

describe('<AuditLogFilterForm />', () => {
  it('renders all six filter fields and the Clear button', () => {
    render(<AuditLogFilterForm value={empty} onChange={vi.fn()} />);

    expect(screen.getByTestId('audit-log-filter-form')).toBeInTheDocument();
    expect(screen.getByLabelText(/since/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/until/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/^action$/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/actor username/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/target type/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/target id/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^clear$/i })).toBeInTheDocument();
  });

  it('typing into Action field accumulates correctly and includes all fields', async () => {
    const user = userEvent.setup();
    const spy = vi.fn();
    render(<StatefulForm onChangeSpy={spy} />);

    await user.type(screen.getByLabelText(/^action$/i), 'user.login');

    // Last call should have the full typed string
    const lastCall = spy.mock.calls[spy.mock.calls.length - 1][0] as AuditLogExportFilters;
    expect(lastCall.action).toBe('user.login');
    // All other fields remain unchanged from initial empty
    expect(lastCall.actor_username).toBe('');
    expect(lastCall.target_type).toBe('');
    expect(lastCall.since).toBe('');
  });

  it('typing into Actor username field accumulates correctly', async () => {
    const user = userEvent.setup();
    const spy = vi.fn();
    render(<StatefulForm onChangeSpy={spy} />);

    await user.type(screen.getByLabelText(/actor username/i), 'alice');

    const lastCall = spy.mock.calls[spy.mock.calls.length - 1][0] as AuditLogExportFilters;
    expect(lastCall.actor_username).toBe('alice');
    expect(lastCall.action).toBe('');
  });

  it('typing into Target type field accumulates correctly', async () => {
    const user = userEvent.setup();
    const spy = vi.fn();
    render(<StatefulForm onChangeSpy={spy} />);

    await user.type(screen.getByLabelText(/target type/i), 'switch');

    const lastCall = spy.mock.calls[spy.mock.calls.length - 1][0] as AuditLogExportFilters;
    expect(lastCall.target_type).toBe('switch');
  });

  it('typing into Target ID field accumulates correctly', async () => {
    const user = userEvent.setup();
    const spy = vi.fn();
    render(<StatefulForm onChangeSpy={spy} />);

    await user.type(screen.getByLabelText(/target id/i), '42');

    const lastCall = spy.mock.calls[spy.mock.calls.length - 1][0] as AuditLogExportFilters;
    expect(lastCall.target_id).toBe('42');
  });

  it('Clear button calls onChange with all fields reset to empty strings', async () => {
    const user = userEvent.setup();
    const spy = vi.fn();
    const filled: AuditLogExportFilters = {
      since: '2026-01-01T00:00',
      until: '2026-12-31T23:59',
      action: 'user.login',
      actor_username: 'alice',
      target_type: 'switch',
      target_id: '42',
    };
    render(<StatefulForm initial={filled} onChangeSpy={spy} />);

    await user.click(screen.getByRole('button', { name: /^clear$/i }));

    expect(spy).toHaveBeenCalledOnce();
    const cleared = spy.mock.calls[0][0] as AuditLogExportFilters;
    expect(cleared.since).toBe('');
    expect(cleared.until).toBe('');
    expect(cleared.action).toBe('');
    expect(cleared.actor_username).toBe('');
    expect(cleared.target_type).toBe('');
    expect(cleared.target_id).toBe('');
  });
});
