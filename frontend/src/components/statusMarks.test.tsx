// Status marks carry a second cue (a word and an icon), and KPI tiles show
// the number in the serif `kpi` variant in the body text colour. Rendered in
// both theme modes, because ok and down have about the same luminance.

import { render, screen } from '@testing-library/react';
import { ThemeProvider } from '@mui/material';
import { describe, expect, it } from 'vitest';
import type { ReactElement } from 'react';
import { getTheme } from '../theme';
import { DARK, FONT, LIGHT } from '../theme/tokens';
import { StatusChip } from './StatusChip';
import { StatCard } from './StatCard';
import { SshHostKeyStateChip } from './SshHostKeyStatusChip';
import { TruncatedCell } from './TruncatedCell';

const MODES = [
  ['light', LIGHT],
  ['dark', DARK],
] as const;

function renderIn(mode: 'light' | 'dark', ui: ReactElement) {
  return render(<ThemeProvider theme={getTheme(mode)}>{ui}</ThemeProvider>);
}

/** jsdom gives computed colours as rgb(); compare against a hex token. */
function rgb(hex: string): string {
  const n = parseInt(hex.slice(1), 16);
  return `rgb(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255})`;
}

describe('<StatusChip /> second cue', () => {
  it.each([
    ['online', 'Online', 'CheckCircleIcon'],
    ['warning', 'Warning', 'WarningIcon'],
    ['offline', 'Offline', 'CancelIcon'],
    ['unknown', 'Unknown', 'HelpOutlinedIcon'],
  ] as const)('renders %s with a word and its own icon', (status, label, icon) => {
    renderIn('light', <StatusChip status={status} />);
    const chip = screen.getByTestId(`status-${status}`);
    expect(chip).toHaveTextContent(label);
    expect(chip.querySelector(`[data-testid="${icon}"]`)).not.toBeNull();
  });

  it('gives online and offline different icons, not only different colours', () => {
    renderIn('light', (
      <>
        <StatusChip status="online" />
        <StatusChip status="offline" />
      </>
    ));
    const on = screen.getByTestId('status-online').querySelector('svg')?.getAttribute('data-testid');
    const off = screen.getByTestId('status-offline').querySelector('svg')?.getAttribute('data-testid');
    expect(on).toBeTruthy();
    expect(on).not.toBe(off);
  });

  it.each(MODES)('uses the theme status colours in %s mode', (mode, t) => {
    renderIn(mode, (
      <>
        <StatusChip status="online" />
        <StatusChip status="offline" />
      </>
    ));
    expect(getComputedStyle(screen.getByTestId('status-online')).color).toBe(rgb(t.ok));
    expect(getComputedStyle(screen.getByTestId('status-online')).backgroundColor).toBe(rgb(t.okBg));
    expect(getComputedStyle(screen.getByTestId('status-offline')).color).toBe(rgb(t.down));
  });
});

describe('<SshHostKeyStateChip /> second cue', () => {
  it.each([
    ['trusted', 'Trusted', 'GppGoodIcon'],
    ['changed', 'Key changed', 'GppBadIcon'],
    ['unknown', 'Not trusted yet', 'GppMaybeIcon'],
  ] as const)('renders %s with a word and a shield icon of its own shape', (status, label, icon) => {
    renderIn('light', <SshHostKeyStateChip status={status} data-testid="chip" />);
    const chip = screen.getByTestId('chip');
    expect(chip).toHaveTextContent(label);
    expect(chip.querySelector(`[data-testid="${icon}"]`)).not.toBeNull();
  });
});

describe('<StatCard /> KPI tile', () => {
  it.each(MODES)('shows the number in the serif kpi variant in body text colour (%s)', (mode, t) => {
    renderIn(mode, <StatCard title="Inactive Devices" value={7} color="error.main" icon={<span />} />);
    const value = screen.getByTestId('kpi-value');
    expect(value).toHaveTextContent('7');
    expect(value.className).toMatch(/MuiTypography-kpi/);
    const style = getComputedStyle(value);
    expect(style.fontFamily).toMatch(/^"Source Serif 4"/);
    expect(FONT.serif).toMatch(/^"Source Serif 4"/);
    expect(style.color).toBe(rgb(t.text));
    expect(screen.getByText('Inactive Devices')).toBeInTheDocument();
  });
});

describe('<TruncatedCell mono />', () => {
  it('uses the theme mono class, not a hard-coded font family', () => {
    renderIn('light', <TruncatedCell value="00:1b:44:11:3a:b7" mono />);
    const cell = screen.getByText('00:1b:44:11:3a:b7');
    expect(cell).toHaveClass('nm-mono');
    expect(cell.style.fontFamily).toBe('');
  });
});
