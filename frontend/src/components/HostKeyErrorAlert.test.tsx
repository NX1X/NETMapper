// HostKeyErrorAlert: shown only for ssh_host_key_* codes, with a review action.

import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { HostKeyErrorAlert } from './HostKeyErrorAlert';

describe('HostKeyErrorAlert', () => {
  it('renders nothing without a host key code', () => {
    const { container } = render(<HostKeyErrorAlert code={null} message="timeout" />);
    expect(container).toBeEmptyDOMElement();
    const other = render(<HostKeyErrorAlert code="auth_failed" />);
    expect(other.container).toBeEmptyDOMElement();
  });

  it('explains a changed key and calls onReview', async () => {
    const onReview = vi.fn();
    render(<HostKeyErrorAlert code="ssh_host_key_changed" onReview={onReview} />);
    const alert = screen.getByTestId('host-key-error-alert');
    expect(alert).toHaveTextContent(/host key of this device changed/i);
    expect(alert).toHaveTextContent(/sent no credentials/i);
    await userEvent.click(screen.getByRole('button', { name: /review ssh host key/i }));
    expect(onReview).toHaveBeenCalledTimes(1);
  });

  it('explains an unknown key under strict policy', () => {
    render(<HostKeyErrorAlert code="ssh_host_key_unknown" />);
    expect(screen.getByTestId('host-key-error-alert')).toHaveTextContent(/policy is strict/i);
    expect(screen.queryByRole('button')).toBeNull();
  });

  it('falls back to the backend message for a new code', () => {
    render(<HostKeyErrorAlert code="ssh_host_key_future" message="Something new." />);
    expect(screen.getByTestId('host-key-error-alert')).toHaveTextContent('Something new.');
  });
});
