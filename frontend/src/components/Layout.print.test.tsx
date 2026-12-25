// Layout on paper.
//   - The top bar is marked no-print (print.css hides it and the drawer).
//   - While the browser prints, the footer line "NETMapper <version>,
//     printed <date>" is the last thing in <main>; on screen it is absent.

import { act, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Layout } from './Layout';

vi.mock('../hooks/useThemeContext', () => ({
  useThemeContext: () => ({ mode: 'light' as const, toggleTheme: vi.fn() }),
}));

afterEach(() => vi.clearAllMocks());

const renderLayout = () =>
  render(
    <Layout currentPage="dashboard" onNavigate={() => {}} username="admin">
      <div>content</div>
    </Layout>,
  );

describe('<Layout /> print', () => {
  it('marks the top bar no-print and adds the footer only while printing', () => {
    renderLayout();
    expect(document.querySelector('.MuiAppBar-root')).toHaveAttribute('data-no-print', 'true');
    expect(screen.queryByTestId('print-footer')).toBeNull();

    act(() => void window.dispatchEvent(new Event('beforeprint')));
    const footer = screen.getByTestId('print-footer');
    expect(document.getElementById('main')?.lastElementChild).toBe(footer);
    expect(footer).toHaveTextContent(/^NETMapper \S+, printed /);

    act(() => void window.dispatchEvent(new Event('afterprint')));
    expect(screen.queryByTestId('print-footer')).toBeNull();
  });
});
