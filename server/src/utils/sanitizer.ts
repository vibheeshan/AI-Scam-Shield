import crypto from 'crypto';

/**
 * Redacts high-risk PII (OTPs, 12-16 digit card/Aadhaar-like numbers, CVVs, passwords)
 * before storing previews or writing server logs.
 */
export function redactSensitiveTokens(raw: string): string {
  return raw
    .replace(/\b(\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{0,4})\b/g, '[REDACTED_NUMBER]')
    .replace(/\b(otp|pin|cvv|password|passcode|mpin)\s*[:=\-]?\s*\d{3,8}\b/gi, '$1: [REDACTED]')
    .replace(/\b\d{6}\b(?=\s*(?:is your|otp|verification|code))/gi, '[REDACTED_OTP]')
    .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, (m) => {
      const [local, domain] = m.split('@');
      if (!local || !domain) return '[REDACTED_EMAIL]';
      return `${local.slice(0, 2)}***@${domain}`;
    });
}

export function createSafePreview(raw: string, redact = true, maxLength = 320): string {
  const cleaned = raw.replace(/\s+/g, ' ').trim();
  const safe = redact ? redactSensitiveTokens(cleaned) : cleaned;
  return safe.length > maxLength ? `${safe.slice(0, maxLength - 3)}...` : safe;
}

export function createContentHash(raw: string): string {
  return crypto.createHash('sha256').update(raw.trim()).digest('hex');
}

export function extractUrlsFromText(text: string): string[] {
  const matches = text.match(/https?:\/\/[^\s<>"')\]}]+/gi) || [];
  const bareDomains = text.match(/\b(?:bit\.ly|tinyurl\.com|rb\.gy|t\.co|cutt\.ly|shorturl\.at)\/[A-Za-z0-9_-]+/gi) || [];
  const normalizedBare = bareDomains.map((d) => `https://${d}`);
  return Array.from(new Set([...matches, ...normalizedBare])).slice(0, 10);
}
