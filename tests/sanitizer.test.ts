import { describe, expect, it } from 'vitest';
import { createContentHash, createSafePreview, redactSensitiveTokens } from '../server/src/utils/sanitizer.ts';

describe('Input Sanitizer & PII Redaction', () => {
  it('redacts OTP codes, card numbers, and email local parts', () => {
    const raw = 'Your OTP: 482910 for card 4111 2222 3333 4444 sent to alice.sharma@example.com';
    const redacted = redactSensitiveTokens(raw);
    expect(redacted).not.toContain('482910');
    expect(redacted).not.toContain('4111 2222 3333 4444');
    expect(redacted).not.toContain('alice.sharma@example.com');
    expect(redacted).toContain('[REDACTED');
  });

  it('creates deterministic SHA-256 content hashes and bounded previews', () => {
    const h1 = createContentHash('  hello world  ');
    const h2 = createContentHash('hello world');
    expect(h1).toBe(h2);
    expect(h1).toHaveLength(64);
    expect(createSafePreview('a'.repeat(400), true, 100).length).toBeLessThanOrEqual(100);
  });
});
