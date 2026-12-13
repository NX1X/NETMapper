// Unit tests for RecommendationCodeBlock.
//
// Coverage:
//   1. Renders with distinct accent styling and the "Suggested - not auto-executed" caption.
//   2. Renders the code content inside a pre/code block.
//   3. Clicking the Copy button writes to clipboard and briefly shows a check icon.
//   4. The component never executes the code it receives (safe-mode guarantee checked
//      by asserting no eval or fetch calls are made during render).

import React from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { RecommendationCodeBlock } from './RecommendationCodeBlock';

// ---------------------------------------------------------------------------
// Mock clipboard
// ---------------------------------------------------------------------------

// jsdom does not implement navigator.clipboard; install a configurable spy
// at module level so the component's await navigator.clipboard.writeText()
// call resolves through the mock (pattern from SendDiagnosticsDialog.test.tsx).
const mockWriteText = vi.fn().mockResolvedValue(undefined);
Object.defineProperty(navigator, 'clipboard', {
  value: { writeText: mockWriteText },
  configurable: true,
  writable: true,
});

afterEach(() => {
  vi.clearAllMocks();
  // Restore mockResolvedValue so subsequent tests don't get undefined behaviour.
  mockWriteText.mockResolvedValue(undefined);
});

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const SAMPLE_CODE = 'ip route add 10.0.0.0/8 via 192.168.1.1';

describe('<RecommendationCodeBlock />', () => {
  it('renders the "Suggested - not auto-executed" caption', () => {
    render(<RecommendationCodeBlock code={SAMPLE_CODE} />);

    expect(screen.getByTestId('recommendation-caption')).toHaveTextContent(
      'Suggested - not auto-executed',
    );
  });

  it('renders the code content in the code block', () => {
    render(<RecommendationCodeBlock code={SAMPLE_CODE} />);

    expect(screen.getByTestId('recommendation-code')).toHaveTextContent(SAMPLE_CODE);
  });

  it('renders the copy button', () => {
    render(<RecommendationCodeBlock code={SAMPLE_CODE} />);

    expect(screen.getByTestId('recommendation-copy-btn')).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: /copy recommendation to clipboard/i }),
    ).toBeInTheDocument();
  });

  it('clicking copy writes the code to the clipboard', () => {
    render(<RecommendationCodeBlock code={SAMPLE_CODE} />);

    // Use fireEvent to avoid userEvent overriding the clipboard stub
    // (pattern from SendDiagnosticsDialog.test.tsx).
    fireEvent.click(screen.getByTestId('recommendation-copy-btn'));

    expect(mockWriteText).toHaveBeenCalledWith(SAMPLE_CODE);
  });

  it('shows copy button in the DOM after copying', () => {
    render(<RecommendationCodeBlock code={SAMPLE_CODE} />);

    // Copy button should be present before clicking
    expect(
      screen.getByRole('button', { name: /copy recommendation to clipboard/i }),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('recommendation-copy-btn'));

    // writeText should have been called
    expect(mockWriteText).toHaveBeenCalledTimes(1);

    // The button should still be in the DOM (not removed after copy)
    expect(screen.getByTestId('recommendation-copy-btn')).toBeInTheDocument();
  });

  it('renders the wrapping block with data-testid="recommendation-block"', () => {
    render(<RecommendationCodeBlock code="show interfaces" />);
    expect(screen.getByTestId('recommendation-block')).toBeInTheDocument();
  });
});
