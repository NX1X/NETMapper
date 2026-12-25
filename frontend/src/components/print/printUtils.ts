// Shared types, limits and text helpers for the print views (components/print/).
// Kept apart from the components so those files export components only
// (react-refresh/only-export-components).

/** Class of the print-only wrapper. styles/print.css styles it on paper. */
export const PRINT_ONLY_CLASS = 'nm-print-only';

/**
 * At most this many rows go into one printed table. A larger list prints
 * the first rows and a note that says how many were left out.
 */
export const PRINT_ROW_LIMIT = 2000;

export interface PrintColumn<T> {
  /** Column header text. */
  header: string;
  /** Cell text for one row. Return '' or '-' for no value. */
  value: (row: T) => string | number | null | undefined;
  /** Print the cell in the mono face (MAC, IP, port, fingerprint). */
  mono?: boolean;
}

/** Cell text of a value, with '-' for an empty value. */
export function printCell(value: string | number | null | undefined): string {
  if (value === null || value === undefined) return '-';
  const text = String(value).trim();
  return text === '' ? '-' : text;
}

// Vite inlines VITE_APP_VERSION at build time (frontend/Dockerfile).
const APP_VERSION: string = import.meta.env.VITE_APP_VERSION || 'dev';

/** Footer line: "NETMapper <version>, printed <date>[, <organisation>]". */
export function printFooterText(
  orgName: string | null | undefined,
  when: Date = new Date(),
): string {
  const base = `NETMapper ${APP_VERSION}, printed ${when.toLocaleString()}`;
  return orgName ? `${base}, ${orgName}` : base;
}

/** The current date and time as text, for "generated at" lines. */
export function nowText(): string {
  return new Date().toLocaleString();
}

/** Date and time for paper: absolute, never "5 minutes ago". */
export function printDateTime(value: string | null | undefined): string {
  if (!value) return '-';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return '-';
  return d.toLocaleString();
}
