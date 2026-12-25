// Tests for BackToTop: hidden until the page is scrolled past the threshold,
// an accessible name, the scroll honours prefers-reduced-motion, and focus
// moves to the main landmark after the click.

import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { BackToTop, SHOW_AFTER_PX } from './BackToTop';

function scrollWindowTo(y: number) {
  act(() => {
    Object.defineProperty(window, 'pageYOffset', { configurable: true, value: y });
    Object.defineProperty(window, 'scrollY', { configurable: true, value: y });
    window.dispatchEvent(new Event('scroll'));
  });
}

function mockReducedMotion(reduce: boolean) {
  window.matchMedia = vi.fn().mockImplementation((query: string) => ({
    matches: reduce && query.includes('prefers-reduced-motion: reduce'),
    media: query,
    onchange: null,
    addListener: vi.fn(),
    removeListener: vi.fn(),
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    dispatchEvent: vi.fn(),
  })) as unknown as typeof window.matchMedia;
}

describe('<BackToTop />', () => {
  const originalMatchMedia = window.matchMedia;
  let scrollTo: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    scrollTo = vi.fn();
    window.scrollTo = scrollTo as unknown as typeof window.scrollTo;
    scrollWindowTo(0);
  });

  afterEach(() => {
    window.matchMedia = originalMatchMedia;
    scrollWindowTo(0);
  });

  it('renders nothing at the top of the page', () => {
    render(<BackToTop />);
    expect(screen.queryByRole('button', { name: 'Back to top' })).not.toBeInTheDocument();
  });

  it('stays hidden at exactly the threshold and appears past it', () => {
    render(<BackToTop />);
    scrollWindowTo(SHOW_AFTER_PX);
    expect(screen.queryByRole('button', { name: 'Back to top' })).not.toBeInTheDocument();
    scrollWindowTo(SHOW_AFTER_PX + 1);
    expect(screen.getByRole('button', { name: 'Back to top' })).toBeInTheDocument();
  });

  it('hides again when the page is scrolled back up', () => {
    render(<BackToTop />);
    scrollWindowTo(1200);
    expect(screen.getByRole('button', { name: 'Back to top' })).toBeInTheDocument();
    scrollWindowTo(100);
    expect(screen.queryByRole('button', { name: 'Back to top' })).not.toBeInTheDocument();
  });

  it('scrolls smoothly and focuses the main landmark', () => {
    mockReducedMotion(false);
    render(
      <>
        <main id="main">content</main>
        <BackToTop />
      </>,
    );
    scrollWindowTo(1200);
    fireEvent.click(screen.getByRole('button', { name: 'Back to top' }));
    expect(scrollTo).toHaveBeenCalledWith({ top: 0, behavior: 'smooth' });
    const main = screen.getByRole('main');
    expect(main).toHaveAttribute('tabindex', '-1');
    expect(main).toHaveFocus();
  });

  it('jumps without animation when the user prefers reduced motion', () => {
    mockReducedMotion(true);
    render(<BackToTop />);
    scrollWindowTo(1200);
    fireEvent.click(screen.getByRole('button', { name: 'Back to top' }));
    expect(scrollTo).toHaveBeenCalledWith({ top: 0, behavior: 'auto' });
  });

  it('keeps an existing tabindex on the focus target', () => {
    render(
      <>
        <div id="page-top" tabIndex={0}>top</div>
        <BackToTop focusTargetId="page-top" />
      </>,
    );
    scrollWindowTo(1200);
    fireEvent.click(screen.getByRole('button', { name: 'Back to top' }));
    const target = screen.getByText('top');
    expect(target).toHaveAttribute('tabindex', '0');
    expect(target).toHaveFocus();
  });
});
