// @vitest-environment jsdom
import { beforeEach, describe, expect, it } from 'vitest';
import {
  appendChatMessages,
  createOrLoadChatSession,
  fetchCommonIndicatorsForScans,
  getRecommendationDocId,
  getScanDetailsFromFirestore,
  listUserScansFromFirestore,
  purgeExpiredScans,
  readDemoScans,
  saveScanToFirestore,
  startNewChatSession,
  toggleRecommendationCompleted,
  writeDemoScans,
} from '../src/services/firestoreService';
import type { ScamAnalysisResponse, ScanInputType } from '../src/types/scam';

function buildAnalysis(inputType: ScanInputType, indicatorName: string, severity: 'high' | 'critical' = 'high'): ScamAnalysisResponse {
  return {
    riskScore: 84,
    riskLevel: severity === 'critical' ? 'critical' : 'high',
    confidence: 0.9,
    evidenceStrength: 'strong',
    inputType,
    scamCategory: 'KYC & Authority Impersonation',
    summary: `Suspicious ${inputType} detected.`,
    indicators: [
      {
        name: indicatorName,
        severity,
        evidence: 'matched evidence',
        explanation: 'Suspicious pattern detected.',
        sourceLayer: 'rule',
      },
    ],
    recommendedActions: [
      'Do not click links or share OTP.',
      'Report incident at 1930 or cybercrime.gov.in.',
    ],
    explainableBreakdown: {
      whatDetected: 'Detected scam pattern.',
      whySuspicious: 'Matches known fraud vector.',
      concerningParts: indicatorName,
      potentialRisk: 'Financial or account loss.',
      nextSteps: 'Verify independently.',
    },
    signalBreakdown: {
      ruleScore: 80,
      mlProbability: 0.88,
      urlReputationScore: null,
      aiSemanticScore: 82,
      weightsUsed: { ruleEngine: 0.4, mlClassifier: 0.25, aiSemantic: 0.35 },
      topMlTokens: [{ token: 'kyc', weight: 1.4 }],
    },
    externalChecks: { performed: false, results: [] },
    language: 'en',
    sanitizedPreview: `Sample ${inputType} content`,
    sanitizedHash: `${inputType}${'a'.repeat(50)}`.slice(0, 64),
    disclaimer: 'Advisory assessment only.',
  };
}

describe('Phase 7 Frontend-Backend & Offline Demo Data Consistency', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it('persists scans across all 7 input types, aggregates common indicators, and toggles checklists in demo mode', async () => {
    const types: ScanInputType[] = ['message', 'url', 'email', 'screenshot', 'qr', 'document', 'transcript'];
    const ids: string[] = [];

    for (const type of types) {
      const id = await saveScanToFirestore(
        'demo_evaluator',
        buildAnalysis(type, type === 'qr' ? 'UPI Collect Mandate' : 'Urgent KYC Impersonation', 'critical')
      );
      ids.push(id);
    }

    const scans = await listUserScansFromFirestore('demo_evaluator');
    expect(scans).toHaveLength(7);
    expect(new Set(scans.map((s) => s.inputType)).size).toBe(7);

    // Toggle checklist recommendation on first saved scan
    const targetId = ids[0];
    await toggleRecommendationCompleted(targetId, getRecommendationDocId(0), true);
    const details = await getScanDetailsFromFirestore(targetId);
    expect(details?.recommendations?.[0].completed).toBe(true);
    expect(details?.recommendations?.[1].completed).toBe(false);

    // Common warning indicators aggregate properly in demo mode without hitting Firestore
    const common = await fetchCommonIndicatorsForScans('demo_evaluator', scans);
    expect(common.length).toBeGreaterThanOrEqual(2);
    expect(common[0].name).toBe('Urgent KYC Impersonation');
    expect(common[0].count).toBe(6);
    expect(common[1].name).toBe('UPI Collect Mandate');
    expect(common[1].count).toBe(1);
  });

  it('persists and rotates AI Assistant chat sessions in Offline Demo mode', async () => {
    const first = await createOrLoadChatSession('demo_evaluator', 'en');
    expect(first.sessionId).toMatch(/^demo_chat_/);
    expect(first.messages).toEqual([]);

    await appendChatMessages(
      'demo_evaluator',
      first.sessionId,
      'Is this SBI KYC link real?',
      'No, SBI never asks for KYC updates via SMS links.',
      'en'
    );

    const reloaded = await createOrLoadChatSession('demo_evaluator', 'en');
    expect(reloaded.sessionId).toBe(first.sessionId);
    expect(reloaded.messages).toHaveLength(2);
    expect(reloaded.messages[0].role).toBe('user');
    expect(reloaded.messages[1].role).toBe('assistant');

    const secondSessionId = await startNewChatSession('demo_evaluator', 'hi');
    expect(secondSessionId).not.toBe(first.sessionId);
    const latest = await createOrLoadChatSession('demo_evaluator', 'hi');
    expect(latest.sessionId).toBe(secondSessionId);
    expect(latest.messages).toEqual([]);
  });

  it('purges expired scans strictly older than retentionDays while retaining recent scans', async () => {
    const recentId = await saveScanToFirestore('demo_evaluator', buildAnalysis('message', 'Recent Signal'));
    const oldId = await saveScanToFirestore('demo_evaluator', buildAnalysis('url', 'Old Signal'));

    const oldDate = new Date(Date.now() - 45 * 24 * 60 * 60 * 1000).toISOString();
    const seeded = readDemoScans().map((scan) =>
      scan.id === oldId ? { ...scan, createdAt: oldDate, updatedAt: oldDate } : scan
    );
    writeDemoScans(seeded);

    const purgedCount = await purgeExpiredScans('demo_evaluator', 30);
    expect(purgedCount).toBe(1);

    const remaining = await listUserScansFromFirestore('demo_evaluator');
    expect(remaining.map((s) => s.id)).toEqual([recentId]);
  });
});
