import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import './styles/print.css'
import App from './App.tsx'
import { pushError } from './utils/diagnosticsBuffer.ts'

// Capture unhandled JS errors and promise rejections into the ring buffer so
// the SendDiagnosticsDialog can include them in the prefilled report.
window.addEventListener('error', (ev: ErrorEvent) => {
  pushError(`${ev.message} (${ev.filename}:${ev.lineno})`);
});
window.addEventListener('unhandledrejection', (ev: PromiseRejectionEvent) => {
  const reason = ev.reason instanceof Error
    ? ev.reason.message
    : String(ev.reason);
  pushError(`Unhandled rejection: ${reason}`);
});

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)

if ('serviceWorker' in navigator && import.meta.env.PROD) {
  navigator.serviceWorker.register('/sw.js').catch(() => {
    // SW registration failure is non-fatal; the app works without it.
  });
}
