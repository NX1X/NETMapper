import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import { ToastProvider } from './ToastProvider';
import { DeviceTagsChip } from './DeviceTagsChip';

vi.mock('../services/preferencesApi', () => ({
  preferencesApi: {
    get: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
    listAll: vi.fn(),
  },
  PREFERENCE_KINDS: {
    topology_bookmarks: 'netmapper.topology.bookmarks',
    device_tags: 'netmapper.device_tags',
    dashboard_layout: 'netmapper.dashboard_order',
  },
}));

import { preferencesApi } from '../services/preferencesApi';
const mockGet = preferencesApi.get as ReturnType<typeof vi.fn>;
const mockPut = preferencesApi.put as ReturnType<typeof vi.fn>;

const DEVICE_ID = 42;

const renderChip = () =>
  render(
    <ToastProvider>
      <DeviceTagsChip deviceId={DEVICE_ID} />
    </ToastProvider>
  );

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
});

afterEach(() => {
  localStorage.clear();
});

describe('<DeviceTagsChip /> - render', () => {
  it('renders existing tags from server preference', async () => {
    mockGet.mockResolvedValueOnce({
      kind: 'device_tags',
      value: { '42': ['router', 'core'] },
      updated_at: '2026-01-01T00:00:00Z',
    });
    mockPut.mockResolvedValue({ kind: 'device_tags', value: {}, updated_at: '' });

    renderChip();

    await waitFor(() => {
      expect(screen.getByText('router')).toBeInTheDocument();
      expect(screen.getByText('core')).toBeInTheDocument();
    });
  });

  it('renders the add-tag chip when no tags exist for the device', async () => {
    mockGet.mockResolvedValueOnce({
      kind: 'device_tags',
      value: {},
      updated_at: '2026-01-01T00:00:00Z',
    });
    mockPut.mockResolvedValue({ kind: 'device_tags', value: {}, updated_at: '' });

    renderChip();

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /add tag/i })).toBeInTheDocument();
    });
  });
});

describe('<DeviceTagsChip /> - add tag', () => {
  it('typing a tag name and pressing Enter calls setValue with updated map', { timeout: 15000 }, async () => {
    mockGet.mockResolvedValueOnce({
      kind: 'device_tags',
      value: {},
      updated_at: '2026-01-01T00:00:00Z',
    });
    mockPut.mockResolvedValue({ kind: 'device_tags', value: { '42': ['edge'] }, updated_at: '' });

    const user = userEvent.setup();
    renderChip();

    await waitFor(() => screen.getByRole('button', { name: /add tag/i }));
    await user.click(screen.getByRole('button', { name: /add tag/i }));

    const input = await screen.findByPlaceholderText('Tag name');
    await user.type(input, 'edge');
    await user.keyboard('{Enter}');

    await waitFor(() => {
      expect(screen.getByText('edge')).toBeInTheDocument();
    });

    await waitFor(
      () => {
        expect(mockPut).toHaveBeenCalledWith(
          'device_tags',
          expect.objectContaining({ '42': expect.arrayContaining(['edge']) }),
        );
      },
      { timeout: 2000 },
    );
  });
});

describe('<DeviceTagsChip /> - delete tag', () => {
  it('clicking the delete icon calls setValue without that tag', { timeout: 15000 }, async () => {
    mockGet.mockResolvedValueOnce({
      kind: 'device_tags',
      value: { '42': ['core'] },
      updated_at: '2026-01-01T00:00:00Z',
    });
    mockPut.mockResolvedValue({ kind: 'device_tags', value: { '42': [] }, updated_at: '' });

    const user = userEvent.setup();
    renderChip();

    await waitFor(() => screen.getByText('core'));

    const cancelIcon = document.querySelector('[data-testid="CancelIcon"]');
    expect(cancelIcon).toBeTruthy();
    await user.click(cancelIcon!);

    await waitFor(() => {
      expect(screen.queryByText('core')).not.toBeInTheDocument();
    });

    await waitFor(
      () => {
        expect(mockPut).toHaveBeenCalledWith(
          'device_tags',
          expect.objectContaining({ '42': [] }),
        );
      },
      { timeout: 2000 },
    );
  });
});
