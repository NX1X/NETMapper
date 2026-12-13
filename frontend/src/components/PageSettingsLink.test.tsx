// Tests for PageSettingsLink, a cross-page nav helper.

import React from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import { PageSettingsLink } from './PageSettingsLink';

beforeEach(() => {
  window.location.hash = '';
});

describe('<PageSettingsLink />', () => {
  it('renders a gear IconButton with the supplied label', () => {
    render(<PageSettingsLink target="ai-settings" label="Open AI Settings" />);
    expect(
      screen.getByRole('button', { name: /open ai settings/i }),
    ).toBeInTheDocument();
  });

  it('calls onNavigate with the target when provided', async () => {
    const onNavigate = vi.fn();
    const user = userEvent.setup();
    render(
      <PageSettingsLink
        target="organization"
        label="Open Organization Settings"
        onNavigate={onNavigate}
      />,
    );

    await user.click(
      screen.getByRole('button', { name: /open organization settings/i }),
    );

    expect(onNavigate).toHaveBeenCalledTimes(1);
    expect(onNavigate).toHaveBeenCalledWith('organization');
    expect(window.location.hash).toBe('');
  });

  it('falls back to window.location.hash when onNavigate is not given', async () => {
    const user = userEvent.setup();
    render(<PageSettingsLink target="schedules" label="Open Scan Schedules" />);

    await user.click(
      screen.getByRole('button', { name: /open scan schedules/i }),
    );

    expect(window.location.hash).toBe('#/schedules');
  });

  it('exposes a stable data-testid keyed off the target', () => {
    render(
      <PageSettingsLink target="log-settings" label="Open Log Settings" />,
    );
    expect(
      screen.getByTestId('page-settings-link-log-settings'),
    ).toBeInTheDocument();
  });
});
