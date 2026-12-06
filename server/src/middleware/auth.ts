import type { NextFunction, Request, Response } from 'express';
import { getApps, initializeApp } from 'firebase-admin/app';
import { getAuth, type DecodedIdToken } from 'firebase-admin/auth';
import firebaseConfig from '../../../firebase-applet-config.json' with { type: 'json' };
import { recordAuditEvent } from '../services/auditLogService.ts';

if (!getApps().length) {
  initializeApp({
    projectId: firebaseConfig.projectId,
  });
}

export const adminAuth = getAuth();

export const DEMO_OFFLINE_TOKEN = 'demo-offline-token';
export const DEMO_UID = 'demo_evaluator';

export function isDemoModeEnabled(): boolean {
  return process.env.DEMO_MODE === 'true';
}

export function getConfiguredDeveloperEmails(): string[] {
  return (process.env.DEVELOPER_EMAILS || '')
    .split(',')
    .map((email) => email.trim().toLowerCase())
    .filter(Boolean);
}

export interface AuthenticatedRequest extends Request {
  user?: DecodedIdToken;
  idToken?: string;
}

export function isDeveloperToken(decoded?: DecodedIdToken, idToken?: string): boolean {
  if (!decoded) return false;
  if (
    decoded.admin === true ||
    decoded.role === 'developer' ||
    decoded.developer === true
  ) {
    return true;
  }
  const email = typeof decoded.email === 'string' ? decoded.email.toLowerCase() : '';
  if (email && getConfiguredDeveloperEmails().includes(email)) {
    return true;
  }
  if (
    isDemoModeEnabled() &&
    process.env.DEMO_DEVELOPER === 'true' &&
    idToken === DEMO_OFFLINE_TOKEN
  ) {
    return true;
  }
  return false;
}

export async function requireAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    recordAuditEvent({
      eventType: 'auth_failure',
      severity: 'warning',
      route: req.originalUrl,
      statusCode: 401,
      detail: 'Missing Bearer authentication header.',
    });
    res.status(401).json({ error: 'Authentication required. Please sign in with Google.' });
    return;
  }

  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) {
    recordAuditEvent({
      eventType: 'auth_failure',
      severity: 'warning',
      route: req.originalUrl,
      statusCode: 401,
      detail: 'Empty Bearer authentication token.',
    });
    res.status(401).json({ error: 'Authentication token is empty.' });
    return;
  }

  if (isDemoModeEnabled() && token === DEMO_OFFLINE_TOKEN) {
    const nowSeconds = Math.floor(Date.now() / 1000);
    req.user = {
      aud: firebaseConfig.projectId,
      auth_time: nowSeconds,
      exp: nowSeconds + 3600,
      iat: nowSeconds,
      iss: `https://securetoken.google.com/${firebaseConfig.projectId}`,
      sub: DEMO_UID,
      uid: DEMO_UID,
      email: 'demo@aiscamshield.local',
      email_verified: true,
      name: 'Demo Evaluator',
      firebase: {
        identities: {},
        sign_in_provider: 'custom',
      },
    };
    req.idToken = token;
    next();
    return;
  }

  try {
    const decoded = await adminAuth.verifyIdToken(token);
    if (!decoded.email_verified) {
      recordAuditEvent({
        eventType: 'auth_failure',
        severity: 'warning',
        route: req.originalUrl,
        statusCode: 403,
        actorUid: decoded.uid,
        actorEmail: decoded.email,
        detail: 'Rejected unverified email session.',
      });
      res.status(403).json({ error: 'Verified email address is required.' });
      return;
    }
    req.user = decoded;
    req.idToken = token;
    next();
  } catch {
    recordAuditEvent({
      eventType: 'auth_failure',
      severity: 'warning',
      route: req.originalUrl,
      statusCode: 401,
      detail: 'Invalid or expired Firebase ID token.',
    });
    res.status(401).json({ error: 'Invalid or expired authentication session. Please sign in again.' });
  }
}

export function requireDeveloper(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): void {
  if (!req.user) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  if (!isDeveloperToken(req.user, req.idToken)) {
    recordAuditEvent({
      eventType: 'developer_access_denied',
      severity: 'critical',
      route: req.originalUrl,
      statusCode: 403,
      actorUid: req.user.uid,
      actorEmail: req.user.email,
      detail: 'Non-developer user attempted to access restricted Developer Diagnostics endpoint.',
    });
    res.status(403).json({ error: 'Developer privileges required to access diagnostic endpoints.' });
    return;
  }

  recordAuditEvent({
    eventType: 'developer_access_granted',
    severity: 'info',
    route: req.originalUrl,
    statusCode: 200,
    actorUid: req.user.uid,
    actorEmail: req.user.email,
    detail: 'Authorized developer access verified.',
  });
  next();
}

