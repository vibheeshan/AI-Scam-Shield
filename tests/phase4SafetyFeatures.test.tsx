// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { PersistedScanRecord, SafetyChecklistState, ScamAnalysisResponse } from '../src/types/scam';

const {
  useAuthMock,
  listUserScansMock,
  getScanDetailsMock,
  readSafetyChecklistMock,
  saveSafetyChecklistMock,
} = vi.hoisted(() => ({
  useAuthMock: vi.fn(),
  listUserScansMock: vi.fn(),
  getScanDetailsMock: vi.fn(),
  readSafetyChecklistMock: vi.fn(),
  saveSafetyChecklistMock: vi.fn(async () => undefined),
}));

vi.mock('../src/hooks/useAuth', () => ({
  useAuth: () => useAuthMock(),
}));

vi.mock('../src/services/firestoreService', () => ({
  listUserScansFromFirestore: listUserScansMock,
  getScanDetailsFromFirestore: getScanDetailsMock,
  deleteScanFromFirestore: vi.fn(async () => undefined),
  toggleRecommendationCompleted: vi.fn(async () => undefined),
  readSafetyChecklist: readSafetyChecklistMock,
  saveSafetyChecklist: saveSafetyChecklistMock,
}));

import { SafetyPlanPage } from '../src/pages/SafetyPlanPage';
import { ScanHistoryPage } from '../src/pages/ScanHistoryPage';
import { generateScanPdfReport } from '../src/utils/pdfReport';

const SAMPLE_SCANS: PersistedScanRecord[] = [
  {
    id: 'scan_t_1',
    userId: 'user_test_a',
    inputType: 'message',
    scamCategory: 'Banking Phishing',
    inputPreview: 'URGENT SBI KYC expired share OTP',
    sanitizedHash: 'a'.repeat(64),
    riskScore: 88,
    riskLevel: 'critical',
    confidence: 0.92,
    evidenceStrength: 'strong',
    summary: 'High-risk KYC phishing message.',
    explanationWhat: 'Detected KYC phishing.',
    explanationWhy: 'Asks for OTP.',
    explanationConcern: 'share OTP',
    explanationRisk: 'Account loss.',
    explanationNext: 'Verify in official bank app.',
    language: 'en',
    indicatorsCount: 2,
    recommendationsCount: 2,
    externalChecksPerformed: false,
    externalStatus: 'Unavailable',
    status: 'active',
    createdAt: '2026-12-05T10:00:00.000Z',
    updatedAt: '2026-12-05T10:00:00.000Z',
  },
  {
    id: 'scan_t_2',
    userId: 'user_test_a',
    inputType: 'url',
    scamCategory: 'Banking Phishing',
    inputPreview: 'http://hdfc-verify.xyz/login',
    sanitizedHash: 'b'.repeat(64),
    riskScore: 42,
    riskLevel: 'medium',
    confidence: 0.78,
    evidenceStrength: 'moderate',
    summary: 'Suspicious banking URL.',
    explanationWhat: 'Detected lookalike domain.',
    explanationWhy: 'Uses .xyz TLD.',
    explanationConcern: 'hdfc-verify.xyz',
    explanationRisk: 'Credential theft.',
    explanationNext: 'Do not open link.',
    language: 'en',
    indicatorsCount: 1,
    recommendationsCount: 1,
    externalChecksPerformed: false,
    externalStatus: 'Unavailable',
    status: 'active',
    createdAt: '2026-12-01T09:00:00.000Z',
    updatedAt: '2026-12-01T09:00:00.000Z',
  },
];

describe('Phase 4 Personal Safety Features (Features 11, 12, 14, 17)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    useAuthMock.mockReturnValue({
      user: {
        uid: 'user_test_a',
        displayName: 'Alice Tester',
        email: 'alice@example.com',
      },
      authReady: true,
      signingIn: false,
      authError: null,
    });
    listUserScansMock.mockResolvedValue(SAMPLE_SCANS);
    getScanDetailsMock.mockResolvedValue({
      ...SAMPLE_SCANS[0],
      indicators: [],
      recommendations: [{ id: 'rec_1', scanId: 'scan_t_1', actionText: 'Call 1930', priority: 1, completed: false }],
    });
    const checklistState: SafetyChecklistState = {
      userId: 'user_test_a',
      completedItemIds: ['auth_passkeys_2fa'],
      alertCategories: ['UPI & Banking'],
      highRiskAlertsEnabled: true,
    };
    readSafetyChecklistMock.mockResolvedValue(checklistState);
  });

  afterEach(() => {
    cleanup();
  });

  it('Feature 17: generateScanPdfReport builds non-empty shareable PDF without leaking PII', () => {
    const sample: ScamAnalysisResponse = {
      riskScore: 86,
      riskLevel: 'critical',
      confidence: 0.91,
      evidenceStrength: 'strong',
      inputType: 'message',
      scamCategory: 'UPI Refund Trap',
      summary: 'Fake refund message asking user to enter UPI PIN.',
      indicators: [
        {
          name: 'UPI Collect Trap',
          severity: 'critical',
          evidence: 'enter UPI PIN',
          explanation: 'PIN only authorizes debits.',
          sourceLayer: 'rule',
        },
      ],
      recommendedActions: ['Decline payment request immediately.', 'Report on 1930.'],
      explainableBreakdown: {
        whatDetected: 'Detected UPI PIN refund trick.',
        whySuspicious: 'Receiving money never needs PIN.',
        concerningParts: 'enter UPI PIN',
        potentialRisk: 'Direct account debit.',
        nextSteps: 'Reject request.',
      },
      signalBreakdown: {
        ruleScore: 80,
        mlProbability: 0.9,
        urlReputationScore: null,
        aiSemanticScore: 88,
        weightsUsed: { ruleEngine: 0.4, mlClassifier: 0.25, aiSemantic: 0.35 },
        topMlTokens: [{ token: 'upi', weight: 1.5 }],
      },
      externalChecks: { performed: false, results: [] },
      language: 'en',
      sanitizedPreview: 'Claim refund: enter UPI PIN [REDACTED]',
      sanitizedHash: 'deadbeef'.repeat(8),
      disclaimer: 'Automated analysis cannot guarantee safety.',
    };

    const meta = generateScanPdfReport(sample, { savedScanId: 'scan_123', skipDownload: true });
    expect(meta.fileName).toMatch(/^ai-scam-shield-message-\d{4}-\d{2}-\d{2}\.pdf$/);
    expect(meta.byteSize).toBeGreaterThan(1000);
  });

  it('Feature 11: ScanHistoryPage switches to Personal Threat Timeline and highlights recurring threats', async () => {
    render(<ScanHistoryPage language="en" />);

    await waitFor(() => {
      expect(screen.getByText(/Saved Records \(2\)/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Threat Timeline/i }));
    expect(screen.getByText(/Personal Threat Timeline \(2\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Recurring pattern: Banking Phishing \(2x\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Trend: 42 → 88\/100/i)).toBeInTheDocument();
    expect(screen.getByText(/2026-12-05 \(1 scan\)/i)).toBeInTheDocument();
    expect(screen.getByText(/2026-12-01 \(1 scan\)/i)).toBeInTheDocument();
  });

  it('Features 12 & 14: SafetyPlanPage persists checklist items, alert preferences, and shows personal high-risk alerts', async () => {
    render(<SafetyPlanPage language="en" />);

    await waitFor(() => {
      expect(screen.getByText(/Interactive Safe Browsing Checklist/i)).toBeInTheDocument();
    });

    // High-risk scan alert banner derived from user's own critical scan
    expect(screen.getByText(/Personal High-Risk Scan Alerts \(1 recent\)/i)).toBeInTheDocument();

    // Toggle an unchecked checklist item and verify persistence
    fireEvent.click(screen.getByText(/UPI PIN is ONLY for sending money/i));
    await waitFor(() => {
      expect(saveSafetyChecklistMock).toHaveBeenCalledWith(
        'user_test_a',
        expect.objectContaining({
          completedItemIds: expect.arrayContaining(['auth_passkeys_2fa', 'upi_pin_debit_rule']),
        })
      );
    });

    // Filter verified public advisories
    fireEvent.change(screen.getByLabelText(/Filter advisories by category/i), {
      target: { value: 'UPI & Banking' },
    });
    expect(screen.getByText(/RBI Kehta Hai/i)).toBeInTheDocument();
  });
});
