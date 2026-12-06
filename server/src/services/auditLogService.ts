import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type {
  SecurityAuditEvent,
  SecurityAuditEventType,
  SecurityAuditSeverity,
} from '../../../src/types/scam.ts';

const MAX_IN_MEMORY_LOGS = 250;
const inMemoryAuditBuffer: SecurityAuditEvent[] = [];

function resolveAuditLogPath(): string {
  return process.env.AUDIT_LOG_PATH || path.resolve(process.cwd(), 'data/security_audit_logs.jsonl');
}

function scrubDetailText(raw: string): string {
  return raw
    .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer [REDACTED]')
    .replace(/AIza[0-9A-Za-z_-]{20,}/g, '[REDACTED_KEY]')
    .replace(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, (email) => maskEmail(email))
    .slice(0, 220);
}

export function maskEmail(email?: string | null): string {
  if (!email) return 'anonymous';
  const parts = email.split('@');
  if (parts.length !== 2) return 'redacted-actor';
  const local = parts[0];
  const domain = parts[1];
  const prefix = local.slice(0, Math.min(2, local.length));
  return `${prefix}***@${domain}`;
}

export function summarizeActor(uid?: string | null, email?: string | null): string {
  if (!uid && !email) return 'unauthenticated';
  const uidShort = uid ? `${uid.slice(0, 8)}...` : 'no-uid';
  return `${uidShort} (${maskEmail(email)})`;
}

export function recordAuditEvent(input: {
  eventType: SecurityAuditEventType;
  severity: SecurityAuditSeverity;
  route: string;
  statusCode: number;
  actorUid?: string | null;
  actorEmail?: string | null;
  detail: string;
}): SecurityAuditEvent {
  const event: SecurityAuditEvent = {
    id: `aud_${crypto.randomUUID().slice(0, 12)}`,
    timestamp: new Date().toISOString(),
    eventType: input.eventType,
    severity: input.severity,
    route: input.route.slice(0, 120),
    statusCode: input.statusCode,
    actorSummary: summarizeActor(input.actorUid, input.actorEmail),
    detail: scrubDetailText(input.detail),
  };

  inMemoryAuditBuffer.unshift(event);
  if (inMemoryAuditBuffer.length > MAX_IN_MEMORY_LOGS) {
    inMemoryAuditBuffer.length = MAX_IN_MEMORY_LOGS;
  }

  try {
    const filePath = resolveAuditLogPath();
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.appendFileSync(filePath, `${JSON.stringify(event)}\n`, 'utf8');
  } catch {
    // Non-fatal: in-memory buffer retains recent logs if filesystem is read-only
  }

  return event;
}

export function listRecentAuditLogs(limit = 50): SecurityAuditEvent[] {
  const safeLimit = Math.min(Math.max(1, limit), MAX_IN_MEMORY_LOGS);
  const filePath = resolveAuditLogPath();
  if (fs.existsSync(filePath)) {
    try {
      const lines = fs
        .readFileSync(filePath, 'utf8')
        .split('\n')
        .map((l) => l.trim())
        .filter(Boolean);
      const parsed: SecurityAuditEvent[] = [];
      for (let i = lines.length - 1; i >= 0 && parsed.length < safeLimit; i--) {
        try {
          parsed.push(JSON.parse(lines[i]) as SecurityAuditEvent);
        } catch {
          // Ignore malformed line
        }
      }
      if (parsed.length > 0) return parsed;
    } catch {
      // Fallback to memory buffer
    }
  }
  return inMemoryAuditBuffer.slice(0, safeLimit);
}

export function clearInMemoryAuditLogsForTest(): void {
  inMemoryAuditBuffer.length = 0;
}
