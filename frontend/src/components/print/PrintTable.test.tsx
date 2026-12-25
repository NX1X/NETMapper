// Print views: the plain table that replaces a DataGrid on paper, and the
// footer line.
//   - Nothing is in the DOM on screen; `beforeprint` mounts the table with
//     every row (not one grid page), `afterprint` removes it again.
//   - Above the row limit the table stops and says how many rows it left out.
//   - Mono columns carry the mono class; the header is a real <thead>.
//   - The footer names the version, the print date and the organisation.

import { act, render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { PrintTable } from './PrintTable';
import { PRINT_ONLY_CLASS, printFooterText, type PrintColumn } from './printUtils';
import { MONO_CLASS } from '../../theme/tokens';

vi.mock('../../hooks/useOrganization', () => ({
  useOrganization: () => ({ profile: { name: 'Example Org' } }),
}));

import { PrintFooter } from './PrintFooter';

interface Row {
  id: number;
  mac: string;
  name: string;
}

const COLUMNS: PrintColumn<Row>[] = [
  { header: 'Name', value: (r) => r.name },
  { header: 'MAC', value: (r) => r.mac, mono: true },
];

const rows = (n: number): Row[] =>
  Array.from({ length: n }, (_, i) => ({
    id: i + 1,
    name: `host-${i + 1}`,
    mac: `00:11:22:33:44:${String(i % 100).padStart(2, '0')}`,
  }));

const printStart = () => act(() => void window.dispatchEvent(new Event('beforeprint')));
const printEnd = () => act(() => void window.dispatchEvent(new Event('afterprint')));

describe('<PrintTable />', () => {
  it('is not in the DOM on screen and mounts every row while printing', () => {
    render(<PrintTable caption="Devices (all)" columns={COLUMNS} rows={rows(60)} rowKey={(r) => r.id} data-testid="pt" />);
    expect(screen.queryByTestId('pt')).toBeNull();

    printStart();
    const wrap = screen.getByTestId('pt');
    expect(wrap).toHaveClass(PRINT_ONLY_CLASS);
    const table = within(wrap).getByRole('table', { name: 'Devices (all)' });
    // 60 data rows (more than a 25-row grid page) plus the header row.
    expect(within(table).getAllByRole('row')).toHaveLength(61);
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual(['Name', 'MAC']);
    expect(table.querySelector('thead')).not.toBeNull();
    expect(within(wrap).getByText('60 rows.')).toBeInTheDocument();

    printEnd();
    expect(screen.queryByTestId('pt')).toBeNull();
  });

  it('stops at the limit and says how many rows it left out', () => {
    render(<PrintTable caption="Big" columns={COLUMNS} rows={rows(12)} rowKey={(r) => r.id} limit={10} data-testid="pt" />);
    printStart();
    const wrap = screen.getByTestId('pt');
    expect(within(wrap).getAllByRole('row')).toHaveLength(11);
    expect(wrap).toHaveTextContent('Showing the first 10 of 12 rows. 2 rows are left out.');
    printEnd();
  });

  it('prints MAC in the mono face and "-" for an empty cell', () => {
    const data: Row[] = [{ id: 1, name: '', mac: 'aa:bb:cc:dd:ee:ff' }];
    render(<PrintTable caption="One" columns={COLUMNS} rows={data} rowKey={(r) => r.id} alwaysVisible />);
    const cells = screen.getAllByRole('cell');
    expect(cells[0]).toHaveTextContent('-');
    expect(cells[1]).toHaveClass(MONO_CLASS);
    expect(cells[1]).toHaveTextContent('aa:bb:cc:dd:ee:ff');
  });

  it('shows the empty text when no row matches', () => {
    render(<PrintTable caption="None" columns={COLUMNS} rows={[]} rowKey={(r) => r.id} alwaysVisible emptyText="No devices match the filter." />);
    expect(screen.getByText('No devices match the filter.')).toBeInTheDocument();
  });
});

describe('<PrintFooter />', () => {
  it('prints "NETMapper <version>, printed <date>" and the organisation, on paper only', () => {
    render(<PrintFooter />);
    expect(screen.queryByTestId('print-footer')).toBeNull();
    printStart();
    const footer = screen.getByTestId('print-footer');
    expect(footer).toHaveClass(PRINT_ONLY_CLASS);
    expect(footer.textContent).toMatch(/^NETMapper \S+, printed .+, Example Org$/);
    printEnd();
  });

  it('leaves the organisation out when none is set', () => {
    const when = new Date('2026-12-25T10:00:00Z');
    expect(printFooterText(null, when)).toBe(`NETMapper dev, printed ${when.toLocaleString()}`);
    expect(printFooterText('Acme', when)).toBe(`NETMapper dev, printed ${when.toLocaleString()}, Acme`);
  });
});
