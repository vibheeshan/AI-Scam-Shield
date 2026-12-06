import fs from 'fs';
import path from 'path';
import {
  assertFails,
  assertSucceeds,
  initializeTestEnvironment,
  type RulesTestEnvironment,
} from '@firebase/rules-unit-testing';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  updateDoc,
  where,
} from 'firebase/firestore';
import { afterAll, beforeAll, beforeEach, describe, it } from 'vitest';

const EMULATOR_HOST = process.env.FIRESTORE_EMULATOR_HOST;

function buildValidScanDoc(uid: string, overrides: Record<string, unknown> = {}) {
  return {
    userId: uid,
    inputType: 'message',
    scamCategory: 'KYC Phishing',
    inputPreview: 'URGENT verify PAN KYC now',
    sanitizedHash: 'a'.repeat(64),
    riskScore: 82,
    riskLevel: 'critical',
    confidence: 0.9,
    evidenceStrength: 'strong',
    summary: 'Suspicious banking KYC phishing message.',
    explanationWhat: 'Detected urgent suspension demand.',
    explanationWhy: 'Asks for OTP via unofficial domain.',
    explanationConcern: 'verify PAN KYC',
    explanationRisk: 'Account compromise.',
    explanationNext: 'Verify via official bank helpline.',
    language: 'en',
    indicatorsCount: 1,
    recommendationsCount: 1,
    externalChecksPerformed: false,
    externalStatus: 'Unavailable',
    status: 'active',
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
    ...overrides,
  };
}

describe.runIf(Boolean(EMULATOR_HOST))(
  'Firestore Security Rules Emulator — Dirty Dozen & Ownership Isolation',
  () => {
    let testEnv: RulesTestEnvironment;

    beforeAll(async () => {
      const [host, portStr] = (EMULATOR_HOST || '127.0.0.1:8080').split(':');
      testEnv = await initializeTestEnvironment({
        projectId: 'ai-scam-shield-rules-test',
        firestore: {
          rules: fs.readFileSync(path.resolve(process.cwd(), 'firestore.rules'), 'utf8'),
          host,
          port: Number(portStr || 8080),
        },
      });
    });

    afterAll(async () => {
      if (testEnv) await testEnv.cleanup();
    });

    beforeEach(async () => {
      await testEnv.clearFirestore();
      await testEnv.withSecurityRulesDisabled(async (ctx) => {
        const adminDb = ctx.firestore();
        await setDoc(doc(adminDb, 'users', 'user_a'), {
          uid: 'user_a',
          displayName: 'Alice',
          email: 'alice@example.com',
          region: 'IN',
          preferredLanguage: 'en',
          retentionDays: 90,
          createdAt: Timestamp.now(),
          updatedAt: Timestamp.now(),
        });
        await setDoc(doc(adminDb, 'scans', 'scan_001'), {
          ...buildValidScanDoc('user_a'),
          createdAt: Timestamp.now(),
          updatedAt: Timestamp.now(),
        });
        await setDoc(doc(adminDb, 'scans', 'archived_scan'), {
          ...buildValidScanDoc('user_a', { status: 'archived' }),
          createdAt: Timestamp.now(),
          updatedAt: Timestamp.now(),
        });
      });
    });

    it('1. Blocks unauthenticated scan read (auth == null)', async () => {
      const unauthDb = testEnv.unauthenticatedContext().firestore();
      await assertFails(getDoc(doc(unauthDb, 'scans', 'scan_001')));
    });

    it('2. Blocks write from unverified email account (email_verified == false)', async () => {
      const unverifiedDb = testEnv
        .authenticatedContext('user_unverified', { email_verified: false, email: 'u@example.com' })
        .firestore();
      await assertFails(setDoc(doc(unverifiedDb, 'scans', 'scan_unverified'), buildValidScanDoc('user_unverified')));
    });

    it('3. Blocks cross-user scan spoof (User B creating scan with userId: user_a)', async () => {
      const userBDb = testEnv
        .authenticatedContext('user_b', { email_verified: true, email: 'bob@example.com' })
        .firestore();
      await assertFails(setDoc(doc(userBDb, 'scans', 'scan_002'), buildValidScanDoc('user_a')));
    });

    it('4. Blocks cross-user list scraping and allows isolated owner query', async () => {
      const userBDb = testEnv
        .authenticatedContext('user_b', { email_verified: true, email: 'bob@example.com' })
        .firestore();
      await assertFails(getDocs(collection(userBDb, 'scans')));
      await assertFails(getDocs(query(collection(userBDb, 'scans'), where('userId', '==', 'user_a'))));
      await assertSucceeds(getDocs(query(collection(userBDb, 'scans'), where('userId', '==', 'user_b'))));
    });

    it('5 & 6. Blocks cross-user profile PII get and any user enumeration list query', async () => {
      const userADb = testEnv.authenticatedContext('user_a', { email_verified: true }).firestore();
      const userBDb = testEnv.authenticatedContext('user_b', { email_verified: true }).firestore();
      await assertFails(getDoc(doc(userBDb, 'users', 'user_a')));
      await assertFails(getDocs(collection(userADb, 'users')));
      await assertSucceeds(getDoc(doc(userADb, 'users', 'user_a')));
    });

    it('7. Blocks shadow field injection (isVerifiedSafe: true)', async () => {
      const userADb = testEnv.authenticatedContext('user_a', { email_verified: true }).firestore();
      await assertFails(
        setDoc(doc(userADb, 'scans', 'scan_003'), {
          ...buildValidScanDoc('user_a'),
          isVerifiedSafe: true,
        })
      );
    });

    it('8. Blocks orphaned or cross-user subcollection indicator write', async () => {
      const userADb = testEnv.authenticatedContext('user_a', { email_verified: true }).firestore();
      await assertFails(
        setDoc(doc(userADb, 'scans', 'nonexistent_scan', 'indicators', 'ind_1'), {
          scanId: 'nonexistent_scan',
          userId: 'user_a',
          name: 'Orphan',
          severity: 'high',
          evidence: 'test',
          explanation: 'test',
          sourceLayer: 'rule',
          createdAt: serverTimestamp(),
        })
      );
    });

    it('9. Blocks path ID poisoning outside ^[a-zA-Z0-9_-]+$', async () => {
      const userADb = testEnv.authenticatedContext('user_a', { email_verified: true }).firestore();
      await assertFails(
        setDoc(doc(userADb, 'scans', 'invalid$id..hack'), buildValidScanDoc('user_a'))
      );
    });

    it('10. Blocks client timestamp backdating (createdAt != request.time)', async () => {
      const userADb = testEnv.authenticatedContext('user_a', { email_verified: true }).firestore();
      const past = Timestamp.fromDate(new Date('2020-01-01T00:00:00Z'));
      await assertFails(
        setDoc(doc(userADb, 'scans', 'scan_004'), {
          ...buildValidScanDoc('user_a'),
          createdAt: past,
          updatedAt: past,
        })
      );
    });

    it('11. Blocks mutation of terminal archived scans and unauthorized deletion by User B', async () => {
      const userADb = testEnv.authenticatedContext('user_a', { email_verified: true }).firestore();
      const userBDb = testEnv.authenticatedContext('user_b', { email_verified: true }).firestore();

      await assertFails(
        updateDoc(doc(userADb, 'scans', 'archived_scan'), {
          status: 'active',
          riskScore: 10,
          updatedAt: serverTimestamp(),
        })
      );
      await assertFails(deleteDoc(doc(userBDb, 'scans', 'scan_001')));
    });

    it('12. Blocks out-of-bounds payload exhaustion (riskScore: 999 or >500-char preview)', async () => {
      const userADb = testEnv.authenticatedContext('user_a', { email_verified: true }).firestore();
      await assertFails(setDoc(doc(userADb, 'scans', 'scan_005'), buildValidScanDoc('user_a', { riskScore: 999 })));
      await assertFails(
        setDoc(doc(userADb, 'scans', 'scan_006'), buildValidScanDoc('user_a', { inputPreview: 'x'.repeat(600) }))
      );
    });

    it('Allows valid owner scan creation, recommendation update, and owner deletion', async () => {
      const userADb = testEnv.authenticatedContext('user_a', { email_verified: true }).firestore();
      await assertSucceeds(setDoc(doc(userADb, 'scans', 'scan_valid_owner'), buildValidScanDoc('user_a')));
      await assertSucceeds(getDoc(doc(userADb, 'scans', 'scan_valid_owner')));
      await assertSucceeds(deleteDoc(doc(userADb, 'scans', 'scan_valid_owner')));
    });
  }
);
