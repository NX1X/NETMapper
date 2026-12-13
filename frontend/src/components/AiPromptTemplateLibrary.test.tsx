// Tests for AiPromptTemplateLibrary component.
// Prompt template library.

import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import { ToastProvider } from './ToastProvider';
import { AiPromptTemplateLibrary } from './AiPromptTemplateLibrary';
import type { AiPromptTemplate } from '../types';

// ---------------------------------------------------------------------------
// Mock the API module
// ---------------------------------------------------------------------------
const { mockList, mockCreate, mockUpdate, mockRemove } = vi.hoisted(() => ({
  mockList: vi.fn(),
  mockCreate: vi.fn(),
  mockUpdate: vi.fn(),
  mockRemove: vi.fn(),
}));

vi.mock('../services/api', () => ({
  aiPromptTemplateApi: {
    list: mockList,
    create: mockCreate,
    update: mockUpdate,
    remove: mockRemove,
  },
  ApiError: class ApiError extends Error {
    status: number;
    data: unknown;
    constructor(message: string, status: number, data?: unknown) {
      super(message);
      this.name = 'ApiError';
      this.status = status;
      this.data = data;
    }
  },
}));

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------
const myTemplate: AiPromptTemplate = {
  id: 1,
  name: 'My saved template',
  body: 'List all switches',
  user_id: 10,
  created_at: '2026-06-01T10:00:00Z',
  updated_at: '2026-06-01T10:00:00Z',
};

const orgTemplate: AiPromptTemplate = {
  id: 2,
  name: 'Org-wide template',
  body: 'List all alerts',
  user_id: null,
  created_at: '2026-06-01T09:00:00Z',
  updated_at: '2026-06-01T09:00:00Z',
};

// ---------------------------------------------------------------------------
// Render helper
// ---------------------------------------------------------------------------
const renderLibrary = (userRole = 'viewer') =>
  render(
    <ToastProvider>
      <AiPromptTemplateLibrary userRole={userRole} />
    </ToastProvider>,
  );

beforeEach(() => {
  vi.clearAllMocks();
});

// ---------------------------------------------------------------------------
// Tests - rendering
// ---------------------------------------------------------------------------
describe('<AiPromptTemplateLibrary /> - rendering', () => {
  it('renders the heading and new template button', async () => {
    mockList.mockResolvedValueOnce([]);
    renderLibrary();
    expect(screen.getByText(/prompt templates/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /new template/i })).toBeInTheDocument();
    await waitFor(() => expect(mockList).toHaveBeenCalledOnce());
  });

  it('shows template names from the API in the grid', async () => {
    mockList.mockResolvedValueOnce([myTemplate, orgTemplate]);
    renderLibrary();
    await waitFor(() => {
      // Use getAllByText since name might appear more than once (cell + possible chip)
      expect(screen.getAllByText('My saved template').length).toBeGreaterThan(0);
      expect(screen.getAllByText('Org-wide template').length).toBeGreaterThan(0);
    });
  });

  it('shows "Organisation" scope chip for org-wide templates', async () => {
    mockList.mockResolvedValueOnce([orgTemplate]);
    renderLibrary();
    await waitFor(() => {
      expect(screen.getByText('Organisation')).toBeInTheDocument();
    });
  });

  it('shows "My template" scope chip for user-owned templates', async () => {
    mockList.mockResolvedValueOnce([myTemplate]);
    renderLibrary();
    await waitFor(() => {
      // The Chip label for user-owned templates
      expect(screen.getByText('My template')).toBeInTheDocument();
    });
  });

  it('shows load error when list() rejects', async () => {
    mockList.mockRejectedValueOnce(new Error('Network failure'));
    renderLibrary();
    await waitFor(() => {
      expect(screen.getByText(/network failure/i)).toBeInTheDocument();
    });
  });
});

// ---------------------------------------------------------------------------
// Tests - create dialog
// ---------------------------------------------------------------------------
describe('<AiPromptTemplateLibrary /> - create', () => {
  it('opens the create dialog when "New template" is clicked', async () => {
    mockList.mockResolvedValueOnce([]);
    const user = userEvent.setup();
    renderLibrary();
    await waitFor(() => expect(mockList).toHaveBeenCalled());

    await user.click(screen.getByRole('button', { name: /new template/i }));
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /new template/i })).toBeInTheDocument();
  });

  it('creates a template on submit and adds it to the grid', async () => {
    mockList.mockResolvedValueOnce([]);
    const newTpl: AiPromptTemplate = {
      id: 3,
      name: 'My new tpl',
      body: 'Do something',
      user_id: 10,
      created_at: '2026-06-17T10:00:00Z',
      updated_at: '2026-06-17T10:00:00Z',
    };
    mockCreate.mockResolvedValueOnce(newTpl);

    const user = userEvent.setup();
    renderLibrary();
    await waitFor(() => expect(mockList).toHaveBeenCalled());

    await user.click(screen.getByRole('button', { name: /new template/i }));
    await user.type(screen.getByRole('textbox', { name: /template name/i }), 'My new tpl');
    await user.type(screen.getByRole('textbox', { name: /template body/i }), 'Do something');
    await user.click(screen.getByRole('button', { name: /^create$/i }));

    await waitFor(() => {
      expect(mockCreate).toHaveBeenCalledWith(
        expect.objectContaining({ name: 'My new tpl', body: 'Do something' }),
      );
    });
    // New template should appear in grid
    await waitFor(() => {
      expect(screen.getAllByText('My new tpl').length).toBeGreaterThan(0);
    });
  });

  it('shows validation error when name is empty', async () => {
    mockList.mockResolvedValueOnce([]);
    const user = userEvent.setup();
    renderLibrary();
    await waitFor(() => expect(mockList).toHaveBeenCalled());

    await user.click(screen.getByRole('button', { name: /new template/i }));
    await user.click(screen.getByRole('button', { name: /^create$/i }));

    expect(screen.getByText(/name is required/i)).toBeInTheDocument();
    expect(mockCreate).not.toHaveBeenCalled();
  });

  it('Organisation scope option is disabled for non-admin users', async () => {
    mockList.mockResolvedValueOnce([]);
    const user = userEvent.setup();
    renderLibrary('viewer');
    await waitFor(() => expect(mockList).toHaveBeenCalled());

    await user.click(screen.getByRole('button', { name: /new template/i }));

    // Open the scope select by clicking the select element
    // The SelectDisplayProps element has role="combobox" in MUI v7
    const scopeSelectDiv = screen.getByRole('combobox');
    await user.click(scopeSelectDiv);

    // MUI Select renders a listbox in a portal after click
    await waitFor(() => {
      const listbox = screen.queryByRole('listbox');
      if (listbox) {
        const orgOption = within(listbox).getByText(/organisation/i);
        expect(orgOption.closest('[aria-disabled="true"]')).not.toBeNull();
      } else {
        // Fallback: check the MenuItem is disabled via aria-disabled
        const orgItems = screen.getAllByText(/organisation/i);
        const disabledItem = orgItems.find(
          (el) => el.closest('[aria-disabled="true"]') !== null,
        );
        expect(disabledItem).toBeDefined();
      }
    });
  });
});

// ---------------------------------------------------------------------------
// Tests - delete dialog
// ---------------------------------------------------------------------------
describe('<AiPromptTemplateLibrary /> - delete', () => {
  it('opens delete dialog when delete button is clicked', async () => {
    mockList.mockResolvedValueOnce([myTemplate]);
    const user = userEvent.setup();
    renderLibrary();
    // Wait for the grid to render the template
    await waitFor(() => {
      expect(
        screen.getByRole('button', { name: /delete template my saved template/i }),
      ).toBeInTheDocument();
    });

    await user.click(
      screen.getByRole('button', { name: /delete template my saved template/i }),
    );
    // The dialog should open and show the title
    const dialog = screen.getByRole('dialog');
    expect(dialog).toBeInTheDocument();
    expect(within(dialog).getByText(/delete template\?/i)).toBeInTheDocument();
  });

  it('calls remove and removes row from grid on confirm', async () => {
    mockList.mockResolvedValueOnce([myTemplate]);
    mockRemove.mockResolvedValueOnce(undefined);

    const user = userEvent.setup();
    renderLibrary();
    await waitFor(() => {
      expect(
        screen.getByRole('button', { name: /delete template my saved template/i }),
      ).toBeInTheDocument();
    });

    await user.click(
      screen.getByRole('button', { name: /delete template my saved template/i }),
    );

    // Confirm in the dialog
    const dialog = screen.getByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: /^delete$/i }));

    await waitFor(() => {
      expect(mockRemove).toHaveBeenCalledWith(1);
    });
    // Row should be gone
    await waitFor(() => {
      expect(
        screen.queryByRole('button', { name: /delete template my saved template/i }),
      ).not.toBeInTheDocument();
    });
  });

  it('shows delete success toast after removal', async () => {
    mockList.mockResolvedValueOnce([myTemplate]);
    mockRemove.mockResolvedValueOnce(undefined);

    const user = userEvent.setup();
    renderLibrary();
    await waitFor(() => {
      expect(
        screen.getByRole('button', { name: /delete template my saved template/i }),
      ).toBeInTheDocument();
    });

    await user.click(
      screen.getByRole('button', { name: /delete template my saved template/i }),
    );

    const dialog = screen.getByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: /^delete$/i }));

    await waitFor(() => {
      expect(screen.getByText(/template deleted/i)).toBeInTheDocument();
    });
  });
});
