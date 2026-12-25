// Keyboard shortcuts of the command palette.
//
// - Ctrl+K (Cmd+K on macOS) toggles it everywhere, also in text fields.
// - "/" opens it, but only when the focus is not in a place that takes
//   text (input, textarea, select, contenteditable), so typing a "/" in a
//   field still works.

export type PaletteShortcut = 'toggle' | 'open' | null;

function takesText(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  const tag = target.tagName;
  if (tag === 'TEXTAREA' || tag === 'SELECT') return true;
  if (tag === 'INPUT') {
    const type = (target as HTMLInputElement).type;
    // Buttons and boxes do not take text.
    return !['button', 'checkbox', 'radio', 'range', 'reset', 'submit', 'color', 'file', 'image'].includes(
      type,
    );
  }
  return target.getAttribute('role') === 'textbox' || target.getAttribute('role') === 'combobox';
}

export function paletteShortcut(e: KeyboardEvent): PaletteShortcut {
  if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === 'k') return 'toggle';
  if (
    e.key === '/' &&
    !e.ctrlKey &&
    !e.metaKey &&
    !e.altKey &&
    !e.isComposing &&
    !takesText(e.target)
  ) {
    return 'open';
  }
  return null;
}
