import type { NextFunction, Request, Response } from 'express';
import rateLimit from 'express-rate-limit';
import { recordAuditEvent } from '../services/auditLogService.ts';
import type { AuthenticatedRequest } from './auth.ts';

function buildRateLimitHandler(errorMsg: string) {
  return (req: Request, res: Response, _next: NextFunction) => {
    const actor = (req as AuthenticatedRequest).user;
    recordAuditEvent({
      eventType: 'rate_limit_blocked',
      severity: 'warning',
      route: req.originalUrl,
      statusCode: 429,
      actorUid: actor?.uid,
      actorEmail: actor?.email,
      detail: errorMsg,
    });
    res.status(429).json({ error: errorMsg });
  };
}

export const scanRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: Number(process.env.SCAN_RATE_LIMIT_PER_MIN || 25),
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  handler: buildRateLimitHandler('Too many scan requests. Please wait a minute before scanning again.'),
});

export const assistantRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: Number(process.env.ASSISTANT_RATE_LIMIT_PER_MIN || 30),
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  handler: buildRateLimitHandler('Assistant rate limit reached. Please pause briefly before sending another message.'),
});

export const generalApiRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: Number(process.env.GENERAL_RATE_LIMIT_PER_MIN || 120),
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  handler: buildRateLimitHandler('API rate limit exceeded. Please try again shortly.'),
});

