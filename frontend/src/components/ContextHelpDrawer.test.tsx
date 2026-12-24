// Tests for ContextHelpDrawer.

import { render, screen, fireEvent } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ContextHelpDrawer } from './ContextHelpDrawer';

describe('<ContextHelpDrawer />', () => {
  it('renders nothing when open=false', () => {
    render(
      <ContextHelpDrawer
        open={false}
        page="dashboard"
        onClose={vi.fn()}
        onStartTour={vi.fn()}
        hasTour={true}
      />
    );
    // MUI Drawer with open=false still mounts but content is hidden.
    // Verify the heading is NOT visible (role="heading" not found).
    expect(screen.queryByRole('heading', { name: /dashboard help/i })).not.toBeInTheDocument();
  });

  it('renders the page title heading when open=true', () => {
    render(
      <ContextHelpDrawer
        open={true}
        page="dashboard"
        onClose={vi.fn()}
        onStartTour={vi.fn()}
        hasTour={true}
      />
    );
    expect(screen.getByRole('heading', { name: /dashboard help/i })).toBeInTheDocument();
  });

  it('renders the page description text', () => {
    render(
      <ContextHelpDrawer
        open={true}
        page="dashboard"
        onClose={vi.fn()}
        onStartTour={vi.fn()}
        hasTour={true}
      />
    );
    expect(screen.getByText(/live overview of your network/i)).toBeInTheDocument();
  });

  it('renders all common tasks for the dashboard page', () => {
    render(
      <ContextHelpDrawer
        open={true}
        page="dashboard"
        onClose={vi.fn()}
        onStartTour={vi.fn()}
        hasTour={true}
      />
    );
    expect(screen.getByText(/view total device counts at a glance/i)).toBeInTheDocument();
    // The task text "Trigger a manual scan with the "Start Scan" button" is specific enough.
    expect(
      screen.getByText(/trigger a manual scan with the .start scan. button/i)
    ).toBeInTheDocument();
  });

  it('renders "Take the tour" button when hasTour=true', () => {
    render(
      <ContextHelpDrawer
        open={true}
        page="dashboard"
        onClose={vi.fn()}
        onStartTour={vi.fn()}
        hasTour={true}
      />
    );
    expect(
      screen.getByRole('button', { name: /take the dashboard tour/i })
    ).toBeInTheDocument();
  });

  it('does NOT render "Take the tour" button when hasTour=false', () => {
    render(
      <ContextHelpDrawer
        open={true}
        page="dashboard"
        onClose={vi.fn()}
        onStartTour={vi.fn()}
        hasTour={false}
      />
    );
    expect(
      screen.queryByRole('button', { name: /take the dashboard tour/i })
    ).not.toBeInTheDocument();
  });

  it('calls onClose when the close button is clicked', () => {
    const onClose = vi.fn();
    render(
      <ContextHelpDrawer
        open={true}
        page="dashboard"
        onClose={onClose}
        onStartTour={vi.fn()}
        hasTour={true}
      />
    );
    fireEvent.click(screen.getByRole('button', { name: /close help panel/i }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('calls onClose and onStartTour when "Take the tour" is clicked', () => {
    const onClose = vi.fn();
    const onStartTour = vi.fn();
    render(
      <ContextHelpDrawer
        open={true}
        page="dashboard"
        onClose={onClose}
        onStartTour={onStartTour}
        hasTour={true}
      />
    );
    fireEvent.click(screen.getByRole('button', { name: /take the dashboard tour/i }));
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(onStartTour).toHaveBeenCalledTimes(1);
  });

  it('renders "Open the docs" link with the correct URL', () => {
    render(
      <ContextHelpDrawer
        open={true}
        page="devices"
        onClose={vi.fn()}
        onStartTour={vi.fn()}
        hasTour={true}
      />
    );
    const docsLink = screen.getByRole('link', { name: /open devices documentation/i });
    expect(docsLink).toBeInTheDocument();
    expect(docsLink).toHaveAttribute(
      'href',
      'https://netmapper.nx1xlab.dev/docs/devices'
    );
    expect(docsLink).toHaveAttribute('target', '_blank');
  });

  it('renders "Send feedback" as a GitHub new-issue link scoped to the page', () => {
    render(
      <ContextHelpDrawer
        open={true}
        page="devices"
        onClose={vi.fn()}
        onStartTour={vi.fn()}
        hasTour={true}
      />
    );
    const feedbackLink = screen.getByRole('link', {
      name: /send feedback about the devices page/i,
    });
    expect(feedbackLink).toBeInTheDocument();
    const href = feedbackLink.getAttribute('href') ?? '';
    expect(href).toMatch(/^https:\/\/github\.com\/NX1X\/NETMapper\/issues\/new\?title=/);
    expect(href).toMatch(/Devices/);
    expect(href).not.toMatch(/mailto:/);
    expect(feedbackLink).toHaveAttribute('target', '_blank');
    expect(feedbackLink).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('switches help explains SSH host keys and links to the guide', () => {
    render(
      <ContextHelpDrawer
        open={true}
        page="switches"
        onClose={vi.fn()}
        onStartTour={vi.fn()}
        hasTour={false}
      />
    );
    expect(screen.getByRole('heading', { name: 'SSH host keys' })).toBeInTheDocument();
    expect(screen.getByText(/checks the SSH host key of each switch/i)).toBeInTheDocument();
    const link = screen.getByRole('link', { name: /read the ssh host keys guide/i });
    expect(link).toHaveAttribute(
      'href',
      'https://github.com/NX1X/NETMapper/blob/main/docs/admin/ssh-host-keys.md',
    );
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('pages without extra topics render no topic section', () => {
    render(
      <ContextHelpDrawer
        open={true}
        page="dashboard"
        onClose={vi.fn()}
        onStartTour={vi.fn()}
        hasTour={false}
      />
    );
    expect(screen.queryByTestId('page-help-section')).toBeNull();
  });

  it('renders a fallback message for an unknown page key', () => {
    render(
      <ContextHelpDrawer
        open={true}
        page="unknown-xyz"
        onClose={vi.fn()}
        onStartTour={vi.fn()}
        hasTour={false}
      />
    );
    expect(
      screen.getByText(/no help content is available for this page yet/i)
    ).toBeInTheDocument();
  });
});
