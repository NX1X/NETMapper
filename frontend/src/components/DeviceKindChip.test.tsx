// Tests for DeviceKindChip component.
// Smart device categorisation UI.

import { render, screen, fireEvent } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { DeviceKindChip } from './DeviceKindChip';
import type { DeviceKind } from '../types';

describe('<DeviceKindChip /> - label rendering', () => {
  it('renders "Workstation" for kind=workstation', () => {
    render(<DeviceKindChip kind="workstation" />);
    expect(screen.getByText('Workstation')).toBeInTheDocument();
  });

  it('renders "Server" for kind=server', () => {
    render(<DeviceKindChip kind="server" />);
    expect(screen.getByText('Server')).toBeInTheDocument();
  });

  it('renders "IoT" for kind=iot', () => {
    render(<DeviceKindChip kind="iot" />);
    expect(screen.getByText('IoT')).toBeInTheDocument();
  });

  it('renders "Network" for kind=network-equipment', () => {
    render(<DeviceKindChip kind="network-equipment" />);
    expect(screen.getByText('Network')).toBeInTheDocument();
  });

  it('renders "Unknown" (outlined) for kind=null', () => {
    render(<DeviceKindChip kind={null} />);
    const chip = screen.getByText('Unknown');
    expect(chip).toBeInTheDocument();
  });

  it('renders "Unknown" for kind=undefined', () => {
    render(<DeviceKindChip kind={undefined} />);
    expect(screen.getByText('Unknown')).toBeInTheDocument();
  });
});

describe('<DeviceKindChip /> - onClick', () => {
  it('calls onClick when chip is clicked', () => {
    const handler = vi.fn();
    render(<DeviceKindChip kind={'mobile' as DeviceKind} onClick={handler} />);
    fireEvent.click(screen.getByText('Mobile'));
    expect(handler).toHaveBeenCalledTimes(1);
  });

  it('does not throw when onClick is not provided', () => {
    expect(() => {
      render(<DeviceKindChip kind="printer" />);
      fireEvent.click(screen.getByText('Printer'));
    }).not.toThrow();
  });
});

describe('<DeviceKindChip /> - size prop', () => {
  it('accepts size="medium" without error', () => {
    render(<DeviceKindChip kind="server" size="medium" />);
    expect(screen.getByText('Server')).toBeInTheDocument();
  });
});
