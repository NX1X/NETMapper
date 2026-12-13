// Vitest unit tests for LegalAcceptanceModal.
//
// Coverage targets:
//   1. Shows loading spinner while fetching pending docs
//   2. Renders document title and version when pending docs load
//   3. Accept button is disabled when no checkboxes are checked
//   4. Accept button enables only after all checkboxes are checked
//   5. Clicking Accept calls legalApi.accept for each doc, then onAccepted
//   6. If pending returns empty list, modal renders nothing (returns null)
//   7. Modal cannot be closed with Escape key (disableEscapeKeyDown)

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { LegalAcceptanceModal } from './LegalAcceptanceModal';
import type { LegalDocumentSummary, LegalDocument } from '../types';

// ---------------------------------------------------------------------------
// Mocks
// ---------------------------------------------------------------------------

const { mockPending, mockGet, mockAccept } = vi.hoisted(() => ({
  mockPending: vi.fn(),
  mockGet: vi.fn(),
  mockAccept: vi.fn(),
}));

vi.mock('../services/api', () => ({
  legalApi: {
    pending: mockPending,
    get: mockGet,
    accept: mockAccept,
  },
}));

afterEach(() => {
  vi.clearAllMocks();
});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function makeSummary(overrides: Partial<LegalDocumentSummary> = {}): LegalDocumentSummary {
  return {
    id: 1,
    slug: 'terms-of-service',
    title: 'Terms of Service',
    version: '2.0',
    ...overrides,
  };
}

function makeFull(summary: LegalDocumentSummary): LegalDocument {
  return {
    ...summary,
    body_md: 'This is the full content of the document.',
    is_active: true,
  };
}

function renderModal(onAccepted = vi.fn()) {
  return render(<LegalAcceptanceModal open onAccepted={onAccepted} />);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('<LegalAcceptanceModal />', () => {
  it('shows a loading spinner while pending docs are being fetched', () => {
    mockPending.mockReturnValue(new Promise(() => {}));
    renderModal();
    expect(screen.getByRole('progressbar')).toBeInTheDocument();
  });

  it('renders document title and version once loaded', async () => {
    const summary = makeSummary();
    mockPending.mockResolvedValue([summary]);
    mockGet.mockResolvedValue(makeFull(summary));

    renderModal();
    // The subtitle1 heading renders the title. getAllByText because the title
    // also appears in the checkbox label's <strong> element.
    await waitFor(() => {
      expect(screen.getAllByText('Terms of Service').length).toBeGreaterThan(0);
    });
    // Version appears in both the heading span and checkbox label text.
    expect(screen.getAllByText(/v2\.0/).length).toBeGreaterThan(0);
  });

  it('Accept button is disabled when no checkboxes are checked', async () => {
    const summary = makeSummary();
    mockPending.mockResolvedValue([summary]);
    mockGet.mockResolvedValue(makeFull(summary));

    renderModal();
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /accept all/i })).toBeInTheDocument();
    });
    expect(screen.getByRole('button', { name: /accept all/i })).toBeDisabled();
  });

  it('Accept button enables only after all checkboxes are checked', async () => {
    const summary = makeSummary();
    mockPending.mockResolvedValue([summary]);
    mockGet.mockResolvedValue(makeFull(summary));

    const user = userEvent.setup();
    renderModal();

    await waitFor(() => {
      expect(screen.getByRole('checkbox')).toBeInTheDocument();
    });

    await user.click(screen.getByRole('checkbox'));
    expect(screen.getByRole('button', { name: /accept all/i })).toBeEnabled();
  });

  it('calls legalApi.accept for each doc and then onAccepted', async () => {
    const summary = makeSummary();
    mockPending.mockResolvedValue([summary]);
    mockGet.mockResolvedValue(makeFull(summary));
    mockAccept.mockResolvedValue(undefined);

    const user = userEvent.setup();
    const onAccepted = vi.fn();
    renderModal(onAccepted);

    await waitFor(() => {
      expect(screen.getByRole('checkbox')).toBeInTheDocument();
    });

    await user.click(screen.getByRole('checkbox'));
    await user.click(screen.getByRole('button', { name: /accept all/i }));

    await waitFor(() => {
      expect(mockAccept).toHaveBeenCalledWith(summary.id, summary.version);
    });
    await waitFor(() => {
      expect(onAccepted).toHaveBeenCalledTimes(1);
    });
  });

  it('renders nothing (null) when pending returns an empty list', async () => {
    mockPending.mockResolvedValue([]);
    const onAccepted = vi.fn();
    renderModal(onAccepted);

    // After loading completes with zero docs, the component returns null.
    // The dialog title should not be in the DOM.
    await waitFor(() => {
      expect(screen.queryByText(/please review/i)).not.toBeInTheDocument();
    });
    // onAccepted is NOT called automatically - the SPA caller detects the
    // empty pending list and skips opening the modal in the first place.
    expect(onAccepted).not.toHaveBeenCalled();
  });

  it('requires both docs checked before Accept enables with two docs', async () => {
    const s1 = makeSummary({ id: 1, slug: 'tos', title: 'Terms', version: '1.0' });
    const s2 = makeSummary({ id: 2, slug: 'privacy', title: 'Privacy Policy', version: '1.0' });
    mockPending.mockResolvedValue([s1, s2]);
    mockGet.mockImplementation((slug: string) => {
      if (slug === 'tos') return Promise.resolve(makeFull(s1));
      return Promise.resolve(makeFull(s2));
    });

    const user = userEvent.setup();
    renderModal();

    // Tabs for two docs should appear.
    await waitFor(() => {
      expect(screen.getByText('1. Terms')).toBeInTheDocument();
    });

    // Check only the first checkbox - Accept still disabled.
    const checkboxes = screen.getAllByRole('checkbox');
    await user.click(checkboxes[0]);
    expect(screen.getByRole('button', { name: /accept all/i })).toBeDisabled();
  });
});
