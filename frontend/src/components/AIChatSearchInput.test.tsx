// Tests for AIChatSearchInput.
//
// Coverage:
//   1. Renders a text input with the correct aria-label.
//   2. Shows SearchIcon by default; shows CircularProgress when loading.
//   3. Shows clear button when value is non-empty.
//   4. Clear button calls onChange('') and onSearch('').
//   5. onChange is called on every keystroke.
//   6. onSearch is called debounced (mocked timer).
//   7. Dropdown shows hits when open.
//   8. Clicking a hit calls onSelect with conversationId and messageId.
//   9. Shows matched_in chip on each hit.

import { render, screen, act, fireEvent } from '@testing-library/react';
import { describe, expect, it, vi, afterEach } from 'vitest';
import { AIChatSearchInput } from './AIChatSearchInput';
import type { AISearchHit } from '../types';

afterEach(() => {
  vi.clearAllMocks();
});

const SAMPLE_HITS: AISearchHit[] = [
  {
    conversation_id: 1,
    conversation_title: 'VLAN discussion',
    snippet: 'Which VLAN has the most devices?',
    matched_in: 'message',
    message_id: 42,
    occurred_at: '2026-06-01T10:00:00Z',
  },
  {
    conversation_id: 2,
    conversation_title: 'Switch audit',
    snippet: 'Audit of all switches in rack 3',
    matched_in: 'title',
    message_id: null,
    occurred_at: null,
  },
];

const defaultProps = {
  value: '',
  onChange: vi.fn(),
  onSearch: vi.fn(),
  hits: [],
  loading: false,
  onSelect: vi.fn(),
};

describe('<AIChatSearchInput />', () => {
  it('renders the search input with correct aria-label', () => {
    render(<AIChatSearchInput {...defaultProps} />);
    expect(screen.getByRole('textbox', { name: /search ai conversations/i })).toBeInTheDocument();
  });

  it('shows CircularProgress when loading prop is true', () => {
    render(<AIChatSearchInput {...defaultProps} loading={true} />);
    expect(screen.getByRole('progressbar')).toBeInTheDocument();
  });

  it('shows clear button when value is non-empty', () => {
    render(<AIChatSearchInput {...defaultProps} value="vlan" />);
    expect(screen.getByRole('button', { name: /^clear search$/i })).toBeInTheDocument();
  });

  it('does not show clear button when value is empty', () => {
    render(<AIChatSearchInput {...defaultProps} value="" />);
    expect(screen.queryByRole('button', { name: /^clear search$/i })).not.toBeInTheDocument();
  });

  it('calls onChange on every keystroke', () => {
    const onChange = vi.fn();
    render(<AIChatSearchInput {...defaultProps} onChange={onChange} />);
    const input = screen.getByRole('textbox', { name: /search ai conversations/i });
    fireEvent.change(input, { target: { value: 'v' } });
    expect(onChange).toHaveBeenCalledWith('v');
  });

  it('calls onSearch debounced after 300ms', () => {
    vi.useFakeTimers();
    try {
      const onSearch = vi.fn();
      const onChange = vi.fn();
      render(<AIChatSearchInput {...defaultProps} onChange={onChange} onSearch={onSearch} />);
      const input = screen.getByRole('textbox', { name: /search ai conversations/i });

      fireEvent.change(input, { target: { value: 'vlan' } });
      // onSearch should not yet be called before debounce fires.
      expect(onSearch).not.toHaveBeenCalled();
      // Advance timers to trigger debounce.
      act(() => vi.advanceTimersByTime(300));
      expect(onSearch).toHaveBeenCalledWith('vlan');
    } finally {
      vi.useRealTimers();
    }
  });

  it('clear button calls onChange and onSearch with empty string', () => {
    const onChange = vi.fn();
    const onSearch = vi.fn();
    render(
      <AIChatSearchInput
        {...defaultProps}
        value="vlan"
        onChange={onChange}
        onSearch={onSearch}
      />
    );
    const clearBtn = screen.getByRole('button', { name: /^clear search$/i });
    fireEvent.click(clearBtn);
    expect(onChange).toHaveBeenCalledWith('');
    expect(onSearch).toHaveBeenCalledWith('');
  });

  it('shows hit rows in the dropdown when onChange fires and value is non-empty', () => {
    const onChange = vi.fn();
    const { rerender } = render(
      <AIChatSearchInput
        {...defaultProps}
        value=""
        onChange={onChange}
        hits={SAMPLE_HITS}
      />
    );
    const input = screen.getByRole('textbox', { name: /search ai conversations/i });
    // Fire change to set internal open state and simulate parent updating value.
    fireEvent.change(input, { target: { value: 'vlan' } });
    // Simulate parent responding to onChange by updating value prop.
    rerender(
      <AIChatSearchInput
        {...defaultProps}
        value="vlan"
        onChange={onChange}
        hits={SAMPLE_HITS}
      />
    );
    expect(screen.getByTestId('ai-search-dropdown')).toBeInTheDocument();
    expect(screen.getByText('VLAN discussion')).toBeInTheDocument();
    expect(screen.getByText('Switch audit')).toBeInTheDocument();
  });

  it('clicking a hit calls onSelect with conversationId and messageId', () => {
    const onSelect = vi.fn();
    const onChange = vi.fn();
    const { rerender } = render(
      <AIChatSearchInput
        {...defaultProps}
        value=""
        onChange={onChange}
        hits={SAMPLE_HITS}
        onSelect={onSelect}
      />
    );
    // Open the dropdown: fire change then simulate parent updating value prop.
    fireEvent.change(screen.getByRole('textbox', { name: /search ai conversations/i }), {
      target: { value: 'vlan' },
    });
    rerender(
      <AIChatSearchInput
        {...defaultProps}
        value="vlan"
        onChange={onChange}
        hits={SAMPLE_HITS}
        onSelect={onSelect}
      />
    );
    const firstHit = screen.getByRole('button', { name: /go to conversation: vlan discussion/i });
    fireEvent.click(firstHit);
    expect(onSelect).toHaveBeenCalledWith(1, 42);
  });

  it('calls onSelect with undefined messageId when message_id is null', () => {
    const onSelect = vi.fn();
    const onChange = vi.fn();
    const { rerender } = render(
      <AIChatSearchInput
        {...defaultProps}
        value=""
        onChange={onChange}
        hits={[SAMPLE_HITS[1]]}
        onSelect={onSelect}
      />
    );
    fireEvent.change(screen.getByRole('textbox', { name: /search ai conversations/i }), {
      target: { value: 'audit' },
    });
    rerender(
      <AIChatSearchInput
        {...defaultProps}
        value="audit"
        onChange={onChange}
        hits={[SAMPLE_HITS[1]]}
        onSelect={onSelect}
      />
    );
    const hitRow = screen.getByRole('button', { name: /go to conversation: switch audit/i });
    fireEvent.click(hitRow);
    expect(onSelect).toHaveBeenCalledWith(2, undefined);
  });

  it('shows matched_in chip on each hit', () => {
    const onChange = vi.fn();
    const { rerender } = render(
      <AIChatSearchInput
        {...defaultProps}
        value=""
        onChange={onChange}
        hits={SAMPLE_HITS}
      />
    );
    fireEvent.change(screen.getByRole('textbox', { name: /search ai conversations/i }), {
      target: { value: 'vlan' },
    });
    rerender(
      <AIChatSearchInput
        {...defaultProps}
        value="vlan"
        onChange={onChange}
        hits={SAMPLE_HITS}
      />
    );
    expect(screen.getByText('message')).toBeInTheDocument();
    expect(screen.getByText('title')).toBeInTheDocument();
  });
});
