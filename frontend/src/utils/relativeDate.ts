// Relative and absolute date formatting utilities.
// Used by RelativeDate component and available for direct use in pages.

export function relativeDate(input: string | Date | null | undefined): string {
  if (input == null || input === '') return '';
  const date = typeof input === 'string' ? new Date(input) : input;
  if (isNaN(date.getTime())) return '';
  const nowMs = Date.now();
  const diffMs = nowMs - date.getTime();
  const diffSec = diffMs / 1000;
  if (diffSec < 60) return 'just now';
  const diffMin = diffSec / 60;
  if (diffMin < 60) return `${Math.floor(diffMin)}m ago`;
  const diffHour = diffMin / 60;
  if (diffHour < 24) return `${Math.floor(diffHour)}h ago`;
  const diffDay = diffHour / 24;
  if (diffDay < 30) return `${Math.floor(diffDay)}d ago`;
  return date.toLocaleDateString();
}

export function absoluteDate(input: string | Date | null | undefined): string {
  if (input == null || input === '') return '';
  const date = typeof input === 'string' ? new Date(input) : input;
  if (isNaN(date.getTime())) return '';
  return date.toLocaleString();
}
