// Account menu: table density choice, saved per user.

import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Layout } from './Layout';
import { densityKeyFor, getDensity, setDensityUser } from '../services/densityStore';

vi.mock('../hooks/useThemeContext', () => ({
  useThemeContext: () => ({
    mode: 'light' as const,
    toggleTheme: vi.fn(),
  }),
}));

afterEach(() => {
  setDensityUser(null);
  vi.clearAllMocks();
});

const renderLayout = (username: string) =>
  render(
    <Layout currentPage="dashboard" onNavigate={() => {}} username={username}>
      <div>content</div>
    </Layout>,
  );

describe('<Layout /> density menu', () => {
  it('offers Comfortable and Compact as menu radio items and saves the choice', async () => {
    const user = userEvent.setup();
    renderLayout('alice');
    await user.click(screen.getByRole('button', { name: /open account menu/i }));

    const comfortable = screen.getByRole('menuitemradio', { name: /comfortable/i });
    const compact = screen.getByRole('menuitemradio', { name: /compact/i });
    expect(comfortable).toHaveAttribute('aria-checked', 'true');
    expect(compact).toHaveAttribute('aria-checked', 'false');

    await user.click(compact);
    expect(getDensity()).toBe('compact');
    expect(localStorage.getItem(densityKeyFor('alice'))).toBe('compact');
    expect(screen.getByRole('menuitemradio', { name: /compact/i })).toHaveAttribute(
      'aria-checked',
      'true',
    );
  });

  it('loads the saved density of the signed-in user', () => {
    localStorage.setItem(densityKeyFor('bob'), 'compact');
    renderLayout('bob');
    expect(getDensity()).toBe('compact');
  });

  it('goes back to the default when the user signs out', () => {
    localStorage.setItem(densityKeyFor('bob'), 'compact');
    const { unmount } = renderLayout('bob');
    unmount();
    expect(getDensity()).toBe('comfortable');
  });
});
