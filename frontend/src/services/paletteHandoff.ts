// Hand-off from the command palette to a page.
//
// "Add switch" in the palette navigates to the Switches page and asks it to
// open its Add Switch dialog. The request waits here until the page takes
// it, so it works whether the page is already open or still loading.
// Same idea as aiHandoff.ts. Holds a flag only, no data.

type Listener = () => void;

let addSwitchPending = false;
const addSwitchListeners = new Set<Listener>();

/** Ask the Switches page to open its Add Switch dialog. */
export function requestAddSwitch(): void {
  addSwitchPending = true;
  addSwitchListeners.forEach((listener) => listener());
}

/** True once per request: the caller opens the dialog. */
export function takeAddSwitchRequest(): boolean {
  const pending = addSwitchPending;
  addSwitchPending = false;
  return pending;
}

export function subscribeAddSwitch(listener: Listener): () => void {
  addSwitchListeners.add(listener);
  return () => {
    addSwitchListeners.delete(listener);
  };
}
