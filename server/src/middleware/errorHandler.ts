import type { NextFunction, Request, Response } from 'express';
import multer from 'multer';
import { ZodError } from 'zod';
import { recordAuditEvent } from '../services/auditLogService.ts';
import type { AuthenticatedRequest } from './auth.ts';

export class HttpError extends Error {
  statusCode: number;
  constructor(statusCode: number, message: string) {
    super(message);
    this.statusCode = statusCode;
  }
}

export function errorHandler(err: unknown, req: Request, res: Response, _next: NextFunction): void {
  const actor = (req as AuthenticatedRequest).user;

  if (err instanceof ZodError) {
    res.status(400).json({
      error: 'Validation failed.',
      details: err.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
    });
    return;
  }

  if (err instanceof multer.MulterError) {
    recordAuditEvent({
      eventType: 'scan_failure',
      severity: 'warning',
      route: req.originalUrl,
      statusCode: err.code === 'LIMIT_FILE_SIZE' ? 413 : 400,
      actorUid: actor?.uid,
      actorEmail: actor?.email,
      detail: `Rejected file upload (${err.code}).`,
    });
    if (err.code === 'LIMIT_FILE_SIZE') {
      res.status(413).json({ error: 'Uploaded screenshot exceeds the 5 MB maximum file size limit.' });
      return;
    }
    res.status(400).json({ error: `File upload rejected: ${err.message}` });
    return;
  }

  if (err instanceof HttpError) {
    if (err.statusCode >= 400) {
      recordAuditEvent({
        eventType: err.message.toLowerCase().includes('ssrf') ? 'ssrf_blocked' : 'scan_failure',
        severity: err.statusCode >= 500 ? 'critical' : 'warning',
        route: req.originalUrl,
        statusCode: err.statusCode,
        actorUid: actor?.uid,
        actorEmail: actor?.email,
        detail: err.message,
      });
    }
    res.status(err.statusCode).json({ error: err.message });
    return;
  }

  const message = err instanceof Error ? err.message : 'Internal server error.';
  if (message.includes('API_KEY_INVALID') || message.includes('PERMISSION_DENIED') || message.includes('GEMINI_API_KEY')) {
    recordAuditEvent({
      eventType: 'scan_failure',
      severity: 'critical',
      route: req.originalUrl,
      statusCode: 503,
      actorUid: actor?.uid,
      actorEmail: actor?.email,
      detail: 'AI service unavailable due to missing or invalid server credential.',
    });
    res.status(503).json({ error: 'AI analysis service requires a valid server-side GEMINI_API_KEY in Settings > Secrets.' });
    return;
  }
  if (message.includes('RESOURCE_EXHAUSTED') || message.includes('429')) {
    recordAuditEvent({
      eventType: 'rate_limit_blocked',
      severity: 'warning',
      route: req.originalUrl,
      statusCode: 429,
      actorUid: actor?.uid,
      actorEmail: actor?.email,
      detail: 'Upstream AI quota reached (HTTP 429).',
    });
    res.status(429).json({ error: 'Upstream AI quota temporarily reached. Please retry shortly.' });
    return;
  }
  if (message.includes('SSRF protection') || message.includes('blocked') || message.includes('permitted')) {
    recordAuditEvent({
      eventType: 'ssrf_blocked',
      severity: 'critical',
      route: req.originalUrl,
      statusCode: 400,
      actorUid: actor?.uid,
      actorEmail: actor?.email,
      detail: message,
    });
    res.status(400).json({ error: message });
    return;
  }

  recordAuditEvent({
    eventType: 'scan_failure',
    severity: 'critical',
    route: req.originalUrl,
    statusCode: 500,
    actorUid: actor?.uid,
    actorEmail: actor?.email,
    detail: message || 'Unhandled backend exception.',
  });
  console.error('Unhandled API error:', err instanceof Error ? err.message : 'Unknown');
  res.status(500).json({ error: message || 'An unexpected error occurred while processing your request.' });
}

