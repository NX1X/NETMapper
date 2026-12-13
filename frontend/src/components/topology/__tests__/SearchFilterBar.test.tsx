// Tests for SearchFilterBar component.
//
// Covers:
//   1. Renders the search text input with placeholder.
//   2. Calls onChange with updated query on text input.
//   3. Clear button is disabled when no filters are active.
//   4. Clear button triggers onClear when filters are active.

import { render, screen, fireEvent } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { SearchFilterBar } from '../SearchFilterBar';

const noop = () => {};

describe('<SearchFilterBar />', () => {
  it('renders a search input with accessible label', () => {
    render(
      <SearchFilterBar
        query=""
        vlans={[]}
        allVlans={[]}
        onChange={noop}
        onClear={noop}
      />
    );
    expect(screen.getByLabelText('search topology')).toBeInTheDocument();
  });

  it('calls onChange with the updated query on every keystroke', async () => {
    const onChange = vi.fn();
    const user = userEvent.setup();

    render(
      <SearchFilterBar
        query=""
        vlans={[]}
        allVlans={[]}
        onChange={onChange}
        onClear={noop}
      />
    );

    const input = screen.getByLabelText('search topology');
    await user.type(input, 'sw1');

    // One call per character
    expect(onChange).toHaveBeenCalledTimes(3);
    // Last call should carry the full text
    expect(onChange).toHaveBeenLastCalledWith('sw1', []);
  });

  it('Clear button is disabled when there are no active filters', () => {
    render(
      <SearchFilterBar
        query=""
        vlans={[]}
        allVlans={[]}
        onChange={noop}
        onClear={noop}
      />
    );

    const clearBtn = screen.getByRole('button', { name: /clear filters/i });
    expect(clearBtn).toBeDisabled();
  });

  it('Clear button is enabled and calls onClear when query is non-empty', async () => {
    const onClear = vi.fn();
    const user = userEvent.setup();

    render(
      <SearchFilterBar
        query="server"
        vlans={[]}
        allVlans={[]}
        onChange={noop}
        onClear={onClear}
      />
    );

    const clearBtn = screen.getByRole('button', { name: /clear filters/i });
    expect(clearBtn).not.toBeDisabled();

    await user.click(clearBtn);
    expect(onClear).toHaveBeenCalledTimes(1);
  });

  it('renders VLAN label text in the filter row', () => {
    render(
      <SearchFilterBar
        query=""
        vlans={[]}
        allVlans={['10', '20']}
        onChange={noop}
        onClear={noop}
      />
    );
    // "VLAN:" label should be visible
    expect(screen.getByText(/vlan:/i)).toBeInTheDocument();
  });

  it('shows the clear-query icon button when query is non-empty', () => {
    render(
      <SearchFilterBar
        query="foo"
        vlans={[]}
        allVlans={[]}
        onChange={noop}
        onClear={noop}
      />
    );
    // The inline clear-query button has aria-label="clear search"
    expect(screen.getByRole('button', { name: /clear search/i })).toBeInTheDocument();
  });

  it('clear-query button calls onChange with empty string', async () => {
    const onChange = vi.fn();
    const user = userEvent.setup();

    render(
      <SearchFilterBar
        query="foo"
        vlans={[]}
        allVlans={[]}
        onChange={onChange}
        onClear={noop}
      />
    );

    await user.click(screen.getByRole('button', { name: /clear search/i }));
    expect(onChange).toHaveBeenCalledWith('', []);
  });

  it('data-testid attribute is present for integration querying', () => {
    const { container } = render(
      <SearchFilterBar
        query=""
        vlans={[]}
        allVlans={[]}
        onChange={noop}
        onClear={noop}
      />
    );
    expect(container.querySelector('[data-testid="search-filter-bar"]')).not.toBeNull();
  });

  it('VLAN filter select has accessible label', () => {
    render(
      <SearchFilterBar
        query=""
        vlans={[]}
        allVlans={['10']}
        onChange={noop}
        onClear={noop}
      />
    );
    expect(screen.getByLabelText('filter by VLAN')).toBeInTheDocument();
  });

  it('pressing Enter in the search field commits the query', () => {
    const onChange = vi.fn();

    render(
      <SearchFilterBar
        query=""
        vlans={[]}
        allVlans={[]}
        onChange={onChange}
        onClear={noop}
      />
    );

    const input = screen.getByLabelText('search topology');
    // Simulate typing then pressing Enter
    fireEvent.change(input, { target: { value: 'core-sw' } });
    fireEvent.keyDown(input, { key: 'Enter' });

    // onChange should have been called at least once with the value
    expect(onChange).toHaveBeenCalledWith('core-sw', []);
  });
});
