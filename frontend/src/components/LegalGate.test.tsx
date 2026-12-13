// Vitest unit tests for LegalGate (legal-acceptance gate).
//
// Coverage targets:
//   1. Renders nothing when unauthenticated.
//   2. Renders nothing when the pending list is empty.
//   3. Renders a dialog with one panel per pending doc.
//   4. Accept button is disabled until every checkbox is ticked.
//   5. Accept button calls legalApi.accept for each pending doc.
//   6. On error, an alert renders and the dialog stays open.

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { LegalGate } from './LegalGate';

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

const PENDING_DOCS = [
  { id: 10, slug: 'eula', title: 'EULA', version: '1.0' },
  { id: 11, slug: 'privacy', title: 'Privacy Policy', version: '1.0' },
];

function mockBodies() {
  mockGet.mockImplementation(async (slug: string) => ({
    id: slug === 'eula' ? 10 : 11,
    slug,
    title: slug === 'eula' ? 'EULA' : 'Privacy Policy',
    version: '1.0',
    body_md: `Body of ${slug}\n\nSecond paragraph.`,
    is_active: true,
  }));
}

describe('<LegalGate />', () => {
  it('renders nothing when unauthenticated', () => {
    mockPending.mockResolvedValue(PENDING_DOCS);
    mockBodies();
    render(<LegalGate authenticated={false} />);
    expect(screen.queryByTestId('legal-gate')).not.toBeInTheDocument();
  });

  it('renders nothing when the pending list is empty', async () => {
    mockPending.mockResolvedValue([]);
    render(<LegalGate authenticated={true} />);
    await waitFor(() => {
      expect(mockPending).toHaveBeenCalled();
    });
    expect(screen.queryByTestId('legal-gate')).not.toBeInTheDocument();
  });

  it('renders one panel per pending doc', async () => {
    mockPending.mockResolvedValue(PENDING_DOCS);
    mockBodies();
    render(<LegalGate authenticated={true} />);
    await waitFor(() => {
      expect(screen.getByTestId('legal-gate')).toBeInTheDocument();
    });
    expect(screen.getByTestId('legal-gate-doc-eula')).toBeInTheDocument();
    expect(screen.getByTestId('legal-gate-doc-privacy')).toBeInTheDocument();
  });

  it('keeps Accept button disabled until every checkbox is ticked', async () => {
    const user = userEvent.setup();
    mockPending.mockResolvedValue(PENDING_DOCS);
    mockBodies();
    render(<LegalGate authenticated={true} />);
    const acceptBtn = await screen.findByTestId('legal-gate-accept-btn');
    expect(acceptBtn).toBeDisabled();

    const eulaCb = screen.getByTestId('legal-gate-checkbox-eula');
    await user.click(eulaCb);
    expect(acceptBtn).toBeDisabled(); // still one to go

    const ppCb = screen.getByTestId('legal-gate-checkbox-privacy');
    await user.click(ppCb);
    expect(acceptBtn).not.toBeDisabled();
  });

  it('calls accept once per doc on click', async () => {
    const user = userEvent.setup();
    mockPending.mockResolvedValueOnce(PENDING_DOCS).mockResolvedValueOnce([]);
    mockBodies();
    mockAccept.mockResolvedValue(undefined);

    render(<LegalGate authenticated={true} />);
    await screen.findByTestId('legal-gate');
    await user.click(screen.getByTestId('legal-gate-checkbox-eula'));
    await user.click(screen.getByTestId('legal-gate-checkbox-privacy'));
    await user.click(screen.getByTestId('legal-gate-accept-btn'));

    await waitFor(() => {
      expect(mockAccept).toHaveBeenCalledTimes(2);
    });
    expect(mockAccept).toHaveBeenNthCalledWith(1, 10, '1.0');
    expect(mockAccept).toHaveBeenNthCalledWith(2, 11, '1.0');
  });

  it('surfaces an error alert if accept fails', async () => {
    const user = userEvent.setup();
    mockPending.mockResolvedValue(PENDING_DOCS);
    mockBodies();
    mockAccept.mockRejectedValueOnce(new Error('boom'));

    render(<LegalGate authenticated={true} />);
    await screen.findByTestId('legal-gate');
    await user.click(screen.getByTestId('legal-gate-checkbox-eula'));
    await user.click(screen.getByTestId('legal-gate-checkbox-privacy'));
    await user.click(screen.getByTestId('legal-gate-accept-btn'));

    await waitFor(() => {
      expect(screen.getByText(/boom/i)).toBeInTheDocument();
    });
    // Dialog stays open so user can retry.
    expect(screen.getByTestId('legal-gate')).toBeInTheDocument();
  });
});
