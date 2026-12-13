// useToast hook tests.
//
// useToast is a thin useContext wrapper that pulls the pushToast function
// out of ToastContext. It has two observable behaviors:
//
//   1. Returns the pushToast function when rendered inside a ToastProvider.
//   2. Throws a descriptive error when rendered outside one so the caller
//      catches the misconfiguration at first use instead of silently
//      swallowing every toast attempt.

import React from 'react';
import { render, renderHook, screen, act } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { useToast } from './useToast';
import { ToastProvider } from '../components/ToastProvider';
import { ToastContext } from '../contexts/toastContextValue';

describe('useToast', () => {
  it('returns the pushToast function from the surrounding context', () => {
    const spy = vi.fn();
    const wrapper: React.FC<{ children: React.ReactNode }> = ({ children }) => (
      <ToastContext.Provider value={{ pushToast: spy }}>{children}</ToastContext.Provider>
    );

    const { result } = renderHook(() => useToast(), { wrapper });

    // The hook exposes the same function reference that the provider
    // handed down — no wrapping, no memoization surprise.
    expect(result.current).toBe(spy);
  });

  it('forwards arguments to pushToast in order', () => {
    const spy = vi.fn();
    const wrapper: React.FC<{ children: React.ReactNode }> = ({ children }) => (
      <ToastContext.Provider value={{ pushToast: spy }}>{children}</ToastContext.Provider>
    );

    const { result } = renderHook(() => useToast(), { wrapper });
    result.current('Hello');
    result.current('World', 'warning');
    result.current('Boom', 'error', 8000);

    expect(spy).toHaveBeenCalledTimes(3);
    expect(spy).toHaveBeenNthCalledWith(1, 'Hello');
    expect(spy).toHaveBeenNthCalledWith(2, 'World', 'warning');
    expect(spy).toHaveBeenNthCalledWith(3, 'Boom', 'error', 8000);
  });

  it('throws a descriptive error when used outside a ToastProvider', () => {
    // Silence React's console.error emitted for the intentional throw so
    // vitest's output stays clean.
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);

    const Boom: React.FC = () => {
      useToast();
      return null;
    };

    expect(() => render(<Boom />)).toThrow(
      /useToast must be used within ToastProvider/i
    );

    errSpy.mockRestore();
  });

  it('integrates end-to-end with the real ToastProvider (renders the message)', async () => {
    // Verifies that calling pushToast against the real provider actually
    // renders the toast message in the DOM. Catches regressions in the
    // provider <-> hook wiring.
    const Trigger: React.FC = () => {
      const pushToast = useToast();
      return (
        <button
          type="button"
          onClick={() => pushToast('E2E toast fired', 'info', 20_000)}
        >
          fire
        </button>
      );
    };

    render(
      <ToastProvider>
        <Trigger />
      </ToastProvider>
    );

    act(() => {
      screen.getByRole('button', { name: /fire/i }).click();
    });

    expect(await screen.findByText('E2E toast fired')).toBeInTheDocument();
  });
});
