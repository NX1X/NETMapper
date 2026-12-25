// usePrintMode - true while the browser prints the page or builds the PDF.
//
// Print-only content (the plain tables that replace a DataGrid on paper,
// the footer line) mounts only while this is true. It is not in the DOM on
// screen, so it costs nothing there and screen readers and tests do not
// see a second copy of every row.
//
// The browser fires `beforeprint` before it lays out the page for print,
// and `afterprint` when the dialog closes. flushSync commits the render
// inside the `beforeprint` handler, so the print layout already has the
// print-only content. Ctrl+P and the Print buttons both go this way.

import { useEffect, useState } from 'react';
import { flushSync } from 'react-dom';

export function usePrintMode(): boolean {
  const [printing, setPrinting] = useState(false);

  useEffect(() => {
    const onBefore = () => flushSync(() => setPrinting(true));
    const onAfter = () => setPrinting(false);
    window.addEventListener('beforeprint', onBefore);
    window.addEventListener('afterprint', onAfter);
    return () => {
      window.removeEventListener('beforeprint', onBefore);
      window.removeEventListener('afterprint', onAfter);
    };
  }, []);

  return printing;
}
