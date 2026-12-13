// Tests for InstallPwaButton - PWA shell.
//
// Verifies:
//   1. Renders nothing before beforeinstallprompt fires.
//   2. Renders an "Install app" button after the event fires.
//   3. Clicking the button calls event.prompt().

import { render, screen, act } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { InstallPwaButton } from './InstallPwaButton';

afterEach(() => {
  vi.clearAllMocks();
});

function fireInstallPrompt(promptFn = vi.fn().mockResolvedValue({ outcome: 'accepted' })) {
  const event = new Event('beforeinstallprompt');
  Object.assign(event, { prompt: promptFn, userChoice: Promise.resolve({ outcome: 'accepted' }) });
  act(() => {
    window.dispatchEvent(event);
  });
  return { promptFn };
}

describe('<InstallPwaButton />', () => {
  it('renders nothing before beforeinstallprompt fires', () => {
    render(<InstallPwaButton />);
    expect(screen.queryByRole('button', { name: /install/i })).not.toBeInTheDocument();
  });

  it('renders "Install app" button after beforeinstallprompt fires', async () => {
    render(<InstallPwaButton />);
    fireInstallPrompt();
    const btn = await screen.findByRole('button', { name: /install/i });
    expect(btn).toBeInTheDocument();
  });

  it('calls event.prompt() when the button is clicked', async () => {
    const user = userEvent.setup();
    const promptFn = vi.fn().mockResolvedValue({ outcome: 'accepted' });
    render(<InstallPwaButton />);
    fireInstallPrompt(promptFn);

    const btn = await screen.findByRole('button', { name: /install/i });
    await user.click(btn);

    expect(promptFn).toHaveBeenCalledTimes(1);
  });

  it('removes the button after prompt is called (state cleared)', async () => {
    const user = userEvent.setup();
    const promptFn = vi.fn().mockResolvedValue({ outcome: 'accepted' });
    render(<InstallPwaButton />);
    fireInstallPrompt(promptFn);

    const btn = await screen.findByRole('button', { name: /install/i });
    await user.click(btn);

    // After click, deferredPrompt is cleared and the button should be gone.
    expect(screen.queryByRole('button', { name: /install/i })).not.toBeInTheDocument();
  });
});
