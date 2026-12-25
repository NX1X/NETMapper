// Tests for ContextHelpDrawer.

import { render, screen, fireEvent } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ContextHelpDrawer } from './ContextHelpDrawer';
import { PAGE_HELP } from '../data/page-help';
import { NEW_ISSUE_URL, WEBSITE_URL } from '../branding';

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

  it('"Open the guide" opens the bundled guide in the app and closes the panel', () => {
    const onClose = vi.fn();
    render(
      <ContextHelpDrawer
        open={true}
        page="devices"
        onClose={onClose}
        onStartTour={vi.fn()}
        hasTour={true}
      />
    );
    const docsLink = screen.getByRole('link', { name: /open the devices guide/i });
    expect(docsLink).toHaveAttribute('href', '#/docs?path=user-guide.md&section=devices');
    expect(docsLink).not.toHaveAttribute('target');
    fireEvent.click(docsLink);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it.each(Object.keys(PAGE_HELP))(
    '%s: no link points at a website /docs/<page> URL',
    (page) => {
      render(
        <ContextHelpDrawer
          open={true}
          page={page}
          onClose={vi.fn()}
          onStartTour={vi.fn()}
          hasTour={false}
        />
      );
      const links = screen.getAllByRole('link');
      expect(links.length).toBeGreaterThan(0);
      for (const link of links) {
        const href = link.getAttribute('href') ?? '';
        expect(href.startsWith(WEBSITE_URL), href).toBe(false);
        expect(href).not.toMatch(/\/docs\/[a-z-]+$/);
        // Guide links stay in the app; only the feedback link leaves it.
        expect(
          href.startsWith('#/docs?path=') || href.startsWith(`${NEW_ISSUE_URL}?`),
          href
        ).toBe(true);
      }
    }
  );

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
    expect(link).toHaveAttribute('href', '#/docs?path=admin%2Fssh-host-keys.md');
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
