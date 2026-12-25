import { afterEach, describe, expect, it } from 'vitest';
import { paletteShortcut } from './paletteShortcut';

function keydown(key: string, target: HTMLElement, init: KeyboardEventInit = {}): KeyboardEvent {
  const event = new KeyboardEvent('keydown', { key, bubbles: true, ...init });
  Object.defineProperty(event, 'target', { value: target });
  return event;
}

afterEach(() => {
  document.body.innerHTML = '';
});

describe('paletteShortcut', () => {
  it('toggles on Ctrl+K and Cmd+K, also inside a text field', () => {
    const field = document.createElement('input');
    expect(paletteShortcut(keydown('k', document.body, { ctrlKey: true }))).toBe('toggle');
    expect(paletteShortcut(keydown('K', document.body, { metaKey: true }))).toBe('toggle');
    expect(paletteShortcut(keydown('k', field, { ctrlKey: true }))).toBe('toggle');
    expect(paletteShortcut(keydown('k', document.body))).toBeNull();
  });

  it('opens on "/" only when the focus does not take text', () => {
    const button = document.createElement('button');
    const checkbox = Object.assign(document.createElement('input'), { type: 'checkbox' });
    expect(paletteShortcut(keydown('/', document.body))).toBe('open');
    expect(paletteShortcut(keydown('/', button))).toBe('open');
    expect(paletteShortcut(keydown('/', checkbox))).toBe('open');

    const text = document.createElement('input');
    const area = document.createElement('textarea');
    const editable = document.createElement('div');
    editable.contentEditable = 'true';
    Object.defineProperty(editable, 'isContentEditable', { value: true });
    expect(paletteShortcut(keydown('/', text))).toBeNull();
    expect(paletteShortcut(keydown('/', area))).toBeNull();
    expect(paletteShortcut(keydown('/', editable))).toBeNull();
    expect(paletteShortcut(keydown('/', document.body, { ctrlKey: true }))).toBeNull();
  });
});
