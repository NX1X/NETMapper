// Tiny singleton handoff for the Cmd+K AI passthrough.
// CommandPalette calls setPendingAiQuery before navigating to #/ai-chat;
// AIChat calls takePendingAiQuery on mount and auto-submits the question.

let pending: string | null = null;

export function setPendingAiQuery(q: string): void {
  pending = q;
}

export function takePendingAiQuery(): string | null {
  const q = pending;
  pending = null;
  return q;
}
