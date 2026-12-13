// Smoke tests for the Help & Support page.
//
// Asserts: page renders, all 4 contact channels are visible, the GitHub Issues
// link points to the new-issue chooser, the contact-form button points at the
// public form, and the email channel shows the operator support email only
// when one is configured (falling back to the contact form otherwise).

import { render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

// Mock useOrganization so each test controls the operator support email.
const mockUseOrganization = vi.fn();
vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => mockUseOrganization(),
}));

import { Help } from './Help';

function setSupportEmail(email: string | null) {
  mockUseOrganization.mockReturnValue({
    profile: email
      ? {
          name: 'Acme Corp',
          support_email: email,
          support_url: null,
          logo_url: null,
          accent_color: null,
          timezone: null,
          locale: null,
          address: null,
          updated_at: null,
        }
      : null,
    loading: false,
    error: null,
    refresh: vi.fn(),
  });
}

beforeEach(() => {
  setSupportEmail(null);
});

describe('<Help />', () => {
  it('renders the Help & Support heading', () => {
    render(<Help />);
    expect(
      screen.getByRole('heading', { name: /help & support/i })
    ).toBeInTheDocument();
  });

  it('renders the GitHub Issues button with the correct href', () => {
    render(<Help />);
    // MUI Tooltip sets aria-label on the child link from the tooltip title text.
    // Query by the tooltip title text (the accessible name).
    const btn = screen.getByRole('link', { name: /open a new issue or feature request on github/i });
    expect(btn).toBeInTheDocument();
    expect(btn).toHaveAttribute(
      'href',
      'https://github.com/NX1X/NETMapper/issues/new/choose'
    );
    expect(btn).toHaveAttribute('target', '_blank');
    expect(btn).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('renders the contact form button', () => {
    render(<Help />);
    // aria-label is the tooltip title text.
    const btn = screen.getByRole('link', {
      name: /open the nx1x lab contact form/i,
    });
    expect(btn).toBeInTheDocument();
    expect(btn).toHaveAttribute('href', 'https://nx1xlab.dev/contact');
    expect(btn).toHaveAttribute('target', '_blank');
    expect(btn).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('renders the LinkedIn link', () => {
    render(<Help />);
    // aria-label is the tooltip title text.
    const btn = screen.getByRole('link', { name: /connect with the maintainer on linkedin/i });
    expect(btn).toBeInTheDocument();
    expect(btn).toHaveAttribute('href', 'https://linkedin.com/in/edenporat');
    expect(btn).toHaveAttribute('target', '_blank');
    expect(btn).toHaveAttribute('rel', 'noopener noreferrer');
  });

  describe('email channel', () => {
    it('renders a mailto to the operator support email when configured', () => {
      setSupportEmail('support@acme.example');
      render(<Help />);
      const link = screen.getByRole('link', { name: 'support@acme.example' });
      expect(link).toHaveAttribute('href', 'mailto:support@acme.example');
      expect(link).not.toHaveAttribute('target');

      const feedback = screen.getByRole('link', { name: /^send feedback$/i });
      expect(feedback.getAttribute('href')).toMatch(/^mailto:support@acme\.example\?subject=/);
    });

    it('renders an external "Contact" link to the contact form when no email is set', () => {
      render(<Help />);
      const link = screen.getByRole('link', { name: 'Contact' });
      expect(link).toHaveAttribute('href', 'https://nx1xlab.dev/contact');
      expect(link).toHaveAttribute('target', '_blank');
      expect(link).toHaveAttribute('rel', 'noopener noreferrer');

      const feedback = screen.getByRole('link', { name: /^send feedback$/i });
      expect(feedback).toHaveAttribute('href', 'https://nx1xlab.dev/contact');
      expect(feedback).toHaveAttribute('target', '_blank');

      expect(document.body.innerHTML).not.toMatch(/mailto:|@nx1xlab\.dev/);
    });
  });

  it('renders the security disclosure warning alert', () => {
    render(<Help />);
    expect(
      screen.getByText(/found a security vulnerability/i)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/please use private disclosure \(not github issues\)/i)
    ).toBeInTheDocument();
  });

  it('renders all 4 contact channel section headings', () => {
    render(<Help />);
    expect(screen.getByText(/1\. github issues/i)).toBeInTheDocument();
    expect(screen.getByText(/2\. contact form/i)).toBeInTheDocument();
    expect(screen.getByText(/3\. linkedin/i)).toBeInTheDocument();
    expect(screen.getByText(/4\. email/i)).toBeInTheDocument();
  });
});
