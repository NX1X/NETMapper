import React from 'react';
import { render, screen, act } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../components/ToastProvider';
import { useToast } from '../hooks/useToast';

// Small consumer component that calls pushToast when clicked.
const Consumer: React.FC<{ msg: string }> = ({ msg }) => {
  const pushToast = useToast();
  return <button onClick={() => pushToast(msg, 'info', 200)}>push</button>;
};

describe('ToastProvider', () => {
  it('renders children without crashing', () => {
    render(
      <ToastProvider>
        <span>hello</span>
      </ToastProvider>
    );
    expect(screen.getByText('hello')).toBeInTheDocument();
  });

  it('shows the toast message after pushToast is called', async () => {
    render(
      <ToastProvider>
        <Consumer msg="test toast" />
      </ToastProvider>
    );

    const btn = screen.getByRole('button', { name: 'push' });
    await act(async () => {
      btn.click();
    });

    expect(screen.getByText('test toast')).toBeInTheDocument();
  });

  it('closes the snackbar after autoHideDuration', async () => {
    vi.useFakeTimers();

    render(
      <ToastProvider>
        <Consumer msg="disappearing toast" />
      </ToastProvider>
    );

    const btn = screen.getByRole('button', { name: 'push' });
    await act(async () => {
      btn.click();
    });

    expect(screen.getByText('disappearing toast')).toBeInTheDocument();

    // Advance timers past the 200ms duration set by Consumer
    await act(async () => {
      vi.advanceTimersByTime(300);
    });

    expect(screen.queryByText('disappearing toast')).not.toBeInTheDocument();

    vi.useRealTimers();
  });

  it('useToast throws when used outside provider', () => {
    const BrokenConsumer: React.FC = () => {
      useToast();
      return null;
    };
    expect(() => render(<BrokenConsumer />)).toThrow('useToast must be used within ToastProvider');
  });
});
