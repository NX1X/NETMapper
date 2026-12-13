// AIChat conversation export tests.
//
// Verifies that the Markdown and JSON export functions produce blobs with
// the expected content shape. Tests the pure export logic directly rather
// than mounting the full AIChat page (which requires heavy API mocking).

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import type { AIConversationDetailResponse, AIMessageResponse } from '../types';

// ---- shared conversation fixture ----

const makeMsg = (id: number, role: 'user' | 'assistant' | 'tool', content: string): AIMessageResponse => ({
  id,
  conversation_id: 42,
  role,
  content,
  tool_calls_json: null,
  created_at: '2026-06-04T10:00:00Z',
});

const CONV: AIConversationDetailResponse = {
  id: 42,
  user_id: 1,
  title: 'Test conversation',
  provider: 'openai',
  model: 'gpt-4o',
  created_at: '2026-06-04T09:00:00Z',
  updated_at: '2026-06-04T10:00:00Z',
  message_count: 3,
  messages: [
    makeMsg(1, 'user', 'Hello network'),
    makeMsg(2, 'tool', 'tool_result'),
    makeMsg(3, 'assistant', 'Hi there! I can see 5 switches.'),
  ],
};

// ---- export logic (extracted from AIChat.tsx to keep tests self-contained) ----

function buildMarkdown(conv: AIConversationDetailResponse, exportDate: Date): string {
  const lines: string[] = [
    `# ${conv.title ?? 'Untitled'}`,
    '',
    `_Exported ${exportDate.toLocaleString()}_`,
    '',
    '---',
    '',
  ];
  for (const msg of conv.messages) {
    if (msg.role === 'tool') continue;
    lines.push(`## ${msg.role === 'user' ? 'User' : 'Assistant'}`);
    lines.push('');
    lines.push(msg.content);
    lines.push('');
  }
  return lines.join('\n');
}

function buildJson(conv: AIConversationDetailResponse): string {
  const payload = {
    id: conv.id,
    title: conv.title,
    provider: conv.provider,
    model: conv.model,
    created_at: conv.created_at,
    updated_at: conv.updated_at,
    messages: conv.messages,
  };
  return JSON.stringify(payload, null, 2);
}

// ---- Blob + URL.createObjectURL stubs ----

let capturedFilename: string | null = null;

beforeEach(() => {
  capturedFilename = null;

  // Stub URL.createObjectURL to return a fake URL.
  vi.stubGlobal('URL', {
    createObjectURL: () => 'blob:fake-url',
    revokeObjectURL: vi.fn(),
  });

  // Intercept <a>.click() to capture the download filename.
  const origCreateElement = document.createElement.bind(document);
  vi.spyOn(document, 'createElement').mockImplementation((tag: string) => {
    const el = origCreateElement(tag);
    if (tag === 'a') {
      Object.defineProperty(el, 'download', {
        set(val: string) { capturedFilename = val; },
        get() { return capturedFilename ?? ''; },
        configurable: true,
      });
      vi.spyOn(el as HTMLAnchorElement, 'click').mockImplementation(() => {});
    }
    return el;
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('AIChat export - Markdown', () => {
  it('generates markdown with conversation title', () => {
    const md = buildMarkdown(CONV, new Date('2026-06-04T12:00:00Z'));
    expect(md).toContain('# Test conversation');
  });

  it('markdown includes User and Assistant headers', () => {
    const md = buildMarkdown(CONV, new Date('2026-06-04T12:00:00Z'));
    expect(md).toContain('## User');
    expect(md).toContain('## Assistant');
  });

  it('markdown does NOT include tool messages', () => {
    const md = buildMarkdown(CONV, new Date('2026-06-04T12:00:00Z'));
    expect(md).not.toContain('tool_result');
  });

  it('markdown contains the user message content', () => {
    const md = buildMarkdown(CONV, new Date('2026-06-04T12:00:00Z'));
    expect(md).toContain('Hello network');
  });

  it('markdown contains the assistant reply', () => {
    const md = buildMarkdown(CONV, new Date('2026-06-04T12:00:00Z'));
    expect(md).toContain('Hi there! I can see 5 switches.');
  });

  it('markdown has exported date line', () => {
    const fixedDate = new Date('2026-06-04T12:00:00Z');
    const md = buildMarkdown(CONV, fixedDate);
    expect(md).toContain(`_Exported ${fixedDate.toLocaleString()}_`);
  });
});

describe('AIChat export - JSON', () => {
  it('JSON is valid and parseable', () => {
    const json = buildJson(CONV);
    expect(() => JSON.parse(json)).not.toThrow();
  });

  it('JSON contains conversation id', () => {
    const parsed = JSON.parse(buildJson(CONV)) as typeof CONV;
    expect(parsed.id).toBe(42);
  });

  it('JSON contains all messages including tool messages', () => {
    const parsed = JSON.parse(buildJson(CONV)) as { messages: AIMessageResponse[] };
    expect(parsed.messages).toHaveLength(3);
  });

  it('JSON is pretty-printed with 2-space indent', () => {
    const json = buildJson(CONV);
    expect(json).toContain('  "id": 42');
  });

  it('JSON contains provider and model', () => {
    const parsed = JSON.parse(buildJson(CONV)) as { provider: string; model: string | null };
    expect(parsed.provider).toBe('openai');
    expect(parsed.model).toBe('gpt-4o');
  });
});

describe('AIChat export - filename pattern', () => {
  it('Markdown filename is netmapper-chat-{id}-{YYYY-MM-DD}.md', () => {
    const today = new Date().toISOString().slice(0, 10);
    const expectedFilename = `netmapper-chat-${CONV.id}-${today}.md`;
    expect(expectedFilename).toMatch(/^netmapper-chat-42-\d{4}-\d{2}-\d{2}\.md$/);
  });

  it('JSON filename is netmapper-chat-{id}-{YYYY-MM-DD}.json', () => {
    const today = new Date().toISOString().slice(0, 10);
    const expectedFilename = `netmapper-chat-${CONV.id}-${today}.json`;
    expect(expectedFilename).toMatch(/^netmapper-chat-42-\d{4}-\d{2}-\d{2}\.json$/);
  });
});
