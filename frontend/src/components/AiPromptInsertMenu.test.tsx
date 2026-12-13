// Tests for AiPromptInsertMenu component.
// Prompt template insert menu for the AI Chat input area.

import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import { ToastProvider } from './ToastProvider';
import { AiPromptInsertMenu } from './AiPromptInsertMenu';
import type { AiPromptTemplate } from '../types';

// ---------------------------------------------------------------------------
// Mock the API module
// ---------------------------------------------------------------------------
const { mockList } = vi.hoisted(() => ({
  mockList: vi.fn(),
}));

vi.mock('../services/api', () => ({
  aiPromptTemplateApi: {
    list: mockList,
  },
}));

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------
const tpl1: AiPromptTemplate = {
  id: 1,
  name: 'Check switches',
  body: 'List all switches with uptime',
  user_id: 10,
  created_at: '2026-06-01T10:00:00Z',
  updated_at: '2026-06-01T10:00:00Z',
};

const tpl2: AiPromptTemplate = {
  id: 2,
  name: 'Org daily report',
  body: 'Generate a network daily report',
  user_id: null,
  created_at: '2026-06-01T09:00:00Z',
  updated_at: '2026-06-01T09:00:00Z',
};

// ---------------------------------------------------------------------------
// Render helper
// ---------------------------------------------------------------------------
const renderMenu = (onInsert = vi.fn()) =>
  render(
    <ToastProvider>
      <AiPromptInsertMenu onInsert={onInsert} />
    </ToastProvider>,
  );

beforeEach(() => {
  vi.clearAllMocks();
});

// ---------------------------------------------------------------------------
// Tests - rendering
// ---------------------------------------------------------------------------
describe('<AiPromptInsertMenu /> - rendering', () => {
  it('renders the Templates trigger button', async () => {
    mockList.mockResolvedValueOnce([]);
    renderMenu();
    await waitFor(() => expect(mockList).toHaveBeenCalledOnce());
    expect(screen.getByRole('button', { name: /^templates$/i })).toBeInTheDocument();
  });

  it('button is disabled while templates are loading', () => {
    // Return a never-resolving promise so loading stays true
    mockList.mockReturnValueOnce(new Promise(() => undefined));
    renderMenu();
    expect(screen.getByRole('button', { name: /^templates$/i })).toBeDisabled();
  });

  it('button is enabled after templates load', async () => {
    mockList.mockResolvedValueOnce([tpl1]);
    renderMenu();
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /^templates$/i })).not.toBeDisabled();
    });
  });
});

// ---------------------------------------------------------------------------
// Tests - menu open / select
// ---------------------------------------------------------------------------
describe('<AiPromptInsertMenu /> - template selection', () => {
  it('shows template names in the menu when opened', async () => {
    mockList.mockResolvedValueOnce([tpl1, tpl2]);
    const user = userEvent.setup();
    renderMenu();

    await waitFor(() =>
      expect(screen.getByRole('button', { name: /^templates$/i })).not.toBeDisabled(),
    );

    await user.click(screen.getByRole('button', { name: /^templates$/i }));

    await waitFor(() => {
      expect(screen.getByText('Check switches')).toBeInTheDocument();
      expect(screen.getByText('Org daily report')).toBeInTheDocument();
    });
  });

  it('calls onInsert with the template body when a template is selected', async () => {
    mockList.mockResolvedValueOnce([tpl1, tpl2]);
    const onInsert = vi.fn();
    const user = userEvent.setup();
    renderMenu(onInsert);

    await waitFor(() =>
      expect(screen.getByRole('button', { name: /^templates$/i })).not.toBeDisabled(),
    );

    await user.click(screen.getByRole('button', { name: /^templates$/i }));
    await waitFor(() => expect(screen.getByText('Check switches')).toBeInTheDocument());

    await user.click(
      screen.getByRole('menuitem', { name: /insert template: check switches/i }),
    );

    expect(onInsert).toHaveBeenCalledWith('List all switches with uptime');
  });

  it('closes the menu after selecting a template', async () => {
    mockList.mockResolvedValueOnce([tpl1]);
    const user = userEvent.setup();
    renderMenu();

    await waitFor(() =>
      expect(screen.getByRole('button', { name: /^templates$/i })).not.toBeDisabled(),
    );

    await user.click(screen.getByRole('button', { name: /^templates$/i }));
    await waitFor(() => expect(screen.getByText('Check switches')).toBeInTheDocument());

    await user.click(
      screen.getByRole('menuitem', { name: /insert template: check switches/i }),
    );

    await waitFor(() => {
      expect(screen.queryByText('Check switches')).not.toBeInTheDocument();
    });
  });
});

// ---------------------------------------------------------------------------
// Tests - empty state
// ---------------------------------------------------------------------------
describe('<AiPromptInsertMenu /> - empty state', () => {
  it('shows empty state message when no templates exist', async () => {
    mockList.mockResolvedValueOnce([]);
    const user = userEvent.setup();
    renderMenu();

    await waitFor(() =>
      expect(screen.getByRole('button', { name: /^templates$/i })).not.toBeDisabled(),
    );

    await user.click(screen.getByRole('button', { name: /^templates$/i }));

    await waitFor(() => {
      expect(
        screen.getByText(/no templates yet\. create one in ai settings/i),
      ).toBeInTheDocument();
    });
  });

  it('empty-state item navigates to AI Settings on click (cross-page link)', async () => {
    mockList.mockResolvedValueOnce([]);
    const user = userEvent.setup();
    renderMenu();

    await waitFor(() =>
      expect(screen.getByRole('button', { name: /^templates$/i })).not.toBeDisabled(),
    );

    await user.click(screen.getByRole('button', { name: /^templates$/i }));

    const item = await screen.findByRole('menuitem', {
      name: /open ai settings to create a prompt template/i,
    });
    await user.click(item);

    expect(window.location.hash).toBe('#/ai-settings');
  });

  it('shows empty state even when list() rejects (fails gracefully)', async () => {
    mockList.mockRejectedValueOnce(new Error('Network error'));
    const user = userEvent.setup();
    renderMenu();

    await waitFor(() =>
      expect(screen.getByRole('button', { name: /^templates$/i })).not.toBeDisabled(),
    );

    await user.click(screen.getByRole('button', { name: /^templates$/i }));

    await waitFor(() => {
      expect(
        screen.getByText(/no templates yet\. create one in ai settings/i),
      ).toBeInTheDocument();
    });
  });
});
