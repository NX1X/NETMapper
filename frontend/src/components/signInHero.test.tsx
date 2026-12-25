// Tests for the sign-in hero colours (Login, Forgot password, Reset
// password): navy hero in light mode, band hero in dark mode, every pair
// at AA contrast.

import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ThemeProvider } from '@mui/material';
import { getTheme } from '../theme';
import { contrast } from '../theme/contrast';
import { DARK, LIGHT } from '../theme/tokens';
import { signInHeroColors } from './signInHero';

vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => ({ profile: null, loading: false, error: null, refresh: vi.fn() }),
  _resetOrganizationCache: vi.fn(),
  refreshOrganizationProfile: vi.fn(),
}));

vi.mock('../services/api', () => ({
  authApi: { forgotPassword: vi.fn() },
  ApiError: class extends Error {},
}));

import { ForgotPassword } from '../pages/ForgotPassword';

describe('signInHeroColors', () => {
  it('is the navy hero in light mode', () => {
    const c = signInHeroColors(getTheme('light'));
    expect(c.bg).toBe(LIGHT.brand);
    expect(c.text).toBe(LIGHT.onBrand);
  });

  it('is the band hero in dark mode', () => {
    const c = signInHeroColors(getTheme('dark'));
    expect(c.bg).toBe(DARK.surfaceBand);
    expect(c.text).toBe(DARK.text);
    expect(c.mark).toBe(DARK.brand);
  });

  it.each(['light', 'dark'] as const)('keeps AA contrast in %s mode', (mode) => {
    const c = signInHeroColors(getTheme(mode));
    expect(contrast(c.text, c.bg)).toBeGreaterThanOrEqual(4.5);
    expect(contrast(c.muted, c.bg)).toBeGreaterThanOrEqual(4.5);
    // The mark rings and the amber sweep are non-text: 3:1.
    expect(contrast(c.mark, c.bg)).toBeGreaterThanOrEqual(3);
    const sweep = mode === 'dark' ? DARK.accent : LIGHT.accent;
    expect(contrast(sweep, c.bg)).toBeGreaterThanOrEqual(3);
  });
});

describe('sign-in card in the app theme', () => {
  it.each([
    ['light', 'rgb(31, 58, 95)'],
    ['dark', 'rgb(35, 42, 52)'],
  ] as const)('ForgotPassword shows the %s hero', (mode, bg) => {
    render(
      <ThemeProvider theme={getTheme(mode)}>
        <ForgotPassword onNavigate={() => {}} />
      </ThemeProvider>,
    );
    const hero = screen.getByTestId('signin-hero');
    expect(getComputedStyle(hero).backgroundColor).toBe(bg);
    // The form and its label are unchanged.
    expect(screen.getByLabelText(/Username or email/i)).toBeInTheDocument();
  });
});
