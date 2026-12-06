// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { FamilySafetyProfileRecord, PersistedScanRecord, ScamAnalysisResponse } from '../src/types/scam';

const {
  useAuthMock,
  scanTranscriptApiMock,
  sendAssistantMessageApiMock,
  fetchMlEvaluationApiMock,
  saveScanToFirestoreMock,
  listFamilyProfilesMock,
  saveFamilyProfileMock,
  deleteFamilyProfileMock,
  listUserScansMock,
  fetchCommonIndicatorsMock,
  createOrLoadChatSessionMock,
  appendChatMessagesMock,
} = vi.hoisted(() => ({
  useAuthMock: vi.fn(),
  scanTranscriptApiMock: vi.fn(),
  sendAssistantMessageApiMock: vi.fn(),
  fetchMlEvaluationApiMock: vi.fn(),
  saveScanToFirestoreMock: vi.fn(async () => 'scan_saved_phase5'),
  listFamilyProfilesMock: vi.fn(),
  saveFamilyProfileMock: vi.fn(),
  deleteFamilyProfileMock: vi.fn(async () => undefined),
  listUserScansMock: vi.fn(),
  fetchCommonIndicatorsMock: vi.fn(async () => []),
  createOrLoadChatSessionMock: vi.fn(),
  appendChatMessagesMock: vi.fn(async () => undefined),
}));

vi.mock('../src/hooks/useAuth', () => ({
  useAuth: () => useAuthMock(),
}));

vi.mock('../src/services/apiClient', () => ({
  scanTranscriptApi: scanTranscriptApiMock,
  sendAssistantMessageApi: sendAssistantMessageApiMock,
  fetchMlEvaluationApi: fetchMlEvaluationApiMock,
  submitDetectionFeedbackApi: vi.fn(),
}));

vi.mock('../src/services/firestoreService', () => ({
  saveScanToFirestore: saveScanToFirestoreMock,
  getRecommendationDocId: (idx: number) => `rec_${idx}`,
  toggleRecommendationCompleted: vi.fn(async () => undefined),
  listFamilyProfiles: listFamilyProfilesMock,
  saveFamilyProfile: saveFamilyProfileMock,
  deleteFamilyProfile: deleteFamilyProfileMock,
  listUserScansFromFirestore: listUserScansMock,
  fetchCommonIndicatorsForScans: fetchCommonIndicatorsMock,
  createOrLoadChatSession: createOrLoadChatSessionMock,
  appendChatMessages: appendChatMessagesMock,
  startNewChatSession: vi.fn(async () => 'sess_new'),
  clearAllUserScans: vi.fn(async () => 0),
}));

// Recharts ResponsiveContainer needs deterministic sizing in jsdom
vi.mock('recharts', async () => {
  const actual = await vi.importActual<typeof import('recharts')>('recharts');
  return {
    ...actual,
    ResponsiveContainer: ({ children }: { children: React.ReactNode }) => (
      <div style={{ width: 500, height: 240 }}>{children}</div>
    ),
  };
});

import { ScanResultReport } from '../src/components/ScanResultReport';
import { AccessibilityProvider } from '../src/hooks/useAccessibility';
import { AssistantPage } from '../src/pages/AssistantPage';
import { AwarenessCenterPage } from '../src/pages/AwarenessCenterPage';
import { FamilySafetyPage } from '../src/pages/FamilySafetyPage';
import { SettingsProfilePage } from '../src/pages/SettingsProfilePage';
import { ThreatIntelligencePage } from '../src/pages/ThreatIntelligencePage';
import { TranscriptAnalyzerPage } from '../src/pages/TranscriptAnalyzerPage';

const SAMPLE_ANALYSIS: ScamAnalysisResponse = {
  riskScore: 88,
  riskLevel: 'critical',
  confidence: 0.92,
  evidenceStrength: 'strong',
  inputType: 'transcript',
  scamCategory: 'Digital Arrest Impersonation',
  summary: 'Caller uses Digital Arrest threat and asks for RBI escrow payment.',
  indicators: [
    {
      name: 'Digital Arrest Coercion',
      severity: 'critical',
      evidence: 'Digital Arrest',
      explanation: 'Authorities do not detain citizens over video calls.',
      sourceLayer: 'rule',
    },
  ],
  recommendedActions: [
    'Disconnect the call immediately.',
    'Do not transfer funds to any verification account.',
    'Report the number on 1930.',
  ],
  explainableBreakdown: {
    whatDetected: 'Detected Digital Arrest threat.',
    whySuspicious: 'Real police never demand video-call payments.',
    concerningParts: 'Digital Arrest',
    potentialRisk: 'Financial extortion.',
    nextSteps: 'Hang up immediately.',
  },
  signalBreakdown: {
    ruleScore: 85,
    mlProbability: 0.91,
    urlReputationScore: null,
    aiSemanticScore: 90,
    weightsUsed: { ruleEngine: 0.4, mlClassifier: 0.25, aiSemantic: 0.35 },
    topMlTokens: [{ token: 'arrest', weight: 1.4 }],
  },
  externalChecks: { performed: false, results: [] },
  language: 'en',
  sanitizedPreview: 'You are under Digital Arrest.',
  sanitizedHash: 'beef'.repeat(16),
  disclaimer: 'Automated analysis cannot guarantee safety.',
};

const CLUSTER_SCANS: PersistedScanRecord[] = [
  {
    id: 'scan_cluster_1',
    userId: 'user_test_a',
    inputType: 'url',
    scamCategory: 'Banking Phishing',
    inputPreview: 'http://fake-sbi-check.xyz/login',
    sanitizedHash: '1'.repeat(64),
    riskScore: 82,
    riskLevel: 'critical',
    confidence: 0.9,
    evidenceStrength: 'strong',
    summary: 'Phishing URL',
    explanationWhat: 'Lookalike bank host',
    explanationWhy: 'Suspicious TLD',
    explanationConcern: 'http://fake-sbi-check.xyz/login',
    explanationRisk: 'Account takeover',
    explanationNext: 'Avoid link',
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
    id: 'scan_cluster_2',
    userId: 'user_test_a',
    inputType: 'message',
    scamCategory: 'Banking Phishing',
    inputPreview: 'Update KYC at http://fake-sbi-check.xyz/kyc immediately',
    sanitizedHash: '2'.repeat(64),
    riskScore: 89,
    riskLevel: 'critical',
    confidence: 0.93,
    evidenceStrength: 'strong',
    summary: 'Phishing SMS linking to same domain',
    explanationWhat: 'KYC lure',
    explanationWhy: 'Shared domain',
    explanationConcern: 'http://fake-sbi-check.xyz/kyc',
    explanationRisk: 'Bank fraud',
    explanationNext: 'Block sender',
    language: 'en',
    indicatorsCount: 2,
    recommendationsCount: 2,
    externalChecksPerformed: false,
    externalStatus: 'Unavailable',
    status: 'active',
    createdAt: '2026-12-05T11:00:00.000Z',
    updatedAt: '2026-12-05T11:00:00.000Z',
  },
];

describe('Phase 5 Advanced & Accessible Features (Features 9, 13, 15, 16, 18, 19, 20)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    document.documentElement.className = '';

    useAuthMock.mockReturnValue({
      user: {
        uid: 'user_test_a',
        displayName: 'Alice Tester',
        email: 'alice@example.com',
      },
      authReady: true,
      signingIn: false,
      authError: null,
      settings: {
        preferredLanguage: 'en',
        region: 'IN',
        dataRetentionDays: 90,
        autoRedactSensitive: true,
        externalReputationEnabled: true,
      },
      getIdToken: vi.fn(async () => 'token-user-a'),
      updateSettings: vi.fn(async () => undefined),
    });

    scanTranscriptApiMock.mockResolvedValue(SAMPLE_ANALYSIS);
    fetchMlEvaluationApiMock.mockResolvedValue(null);
    listUserScansMock.mockResolvedValue(CLUSTER_SCANS);
    createOrLoadChatSessionMock.mockResolvedValue({ sessionId: 'sess_1', messages: [] });
  });

  afterEach(() => {
    cleanup();
    delete (window as unknown as Record<string, unknown>).SpeechRecognition;
    delete (window as unknown as Record<string, unknown>).webkitSpeechRecognition;
  });

  it('Feature 9: TranscriptAnalyzerPage loads preset, analyzes transcript, and renders report', async () => {
    render(<TranscriptAnalyzerPage language="en" onAskAssistant={vi.fn()} />);

    fireEvent.click(screen.getByRole('button', { name: /Fake Customs \/ Digital Arrest Call/i }));
    fireEvent.click(screen.getByRole('button', { name: /Analyze Call Transcript/i }));

    await waitFor(() => {
      expect(scanTranscriptApiMock).toHaveBeenCalledTimes(1);
    });
    expect(saveScanToFirestoreMock).toHaveBeenCalledTimes(1);
    expect(screen.getAllByText(/Digital Arrest/i).length).toBeGreaterThanOrEqual(1);
  });

  it('Feature 13: FamilySafetyPage enforces consent, creates profile, and updates coaching steps', async () => {
    const savedProfile: FamilySafetyProfileRecord = {
      id: 'fam_1',
      userId: 'user_test_a',
      memberAlias: 'Dad',
      roleLabel: 'senior',
      consentConfirmed: true,
      completedModulesCount: 0,
      createdAt: '2026-12-06T00:00:00.000Z',
      updatedAt: '2026-12-06T00:00:00.000Z',
    };
    listFamilyProfilesMock.mockResolvedValue([]);
    saveFamilyProfileMock.mockResolvedValue(savedProfile);

    render(<FamilySafetyPage language="en" />);

    await waitFor(() => {
      expect(screen.getByText(/No family safety cards created yet/i)).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText(/Member Nickname/i), { target: { value: 'Dad' } });
    fireEvent.click(screen.getByRole('button', { name: /Create Family Card/i }));
    expect(screen.getByText(/Please confirm consent/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: /Create Family Card/i }));

    await waitFor(() => {
      expect(saveFamilyProfileMock).toHaveBeenCalledWith(
        'user_test_a',
        expect.objectContaining({ memberAlias: 'Dad', consentConfirmed: true })
      );
    });
    expect(screen.getByText('Dad')).toBeInTheDocument();
  });

  it('Feature 15: AwarenessCenterPage runs Interactive Scam Simulator scenarios and debriefs decisions', () => {
    render(<AwarenessCenterPage />);

    fireEvent.click(screen.getByRole('tab', { name: /Interactive Simulator/i }));
    expect(screen.getByText(/Interactive Scam Decision Simulator/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Refuse QR scanning/i }));
    expect(screen.getByText(/Safe Outcome:/i)).toBeInTheDocument();
    expect(screen.getByText(/Safe Decisions: 1 \/ 4/i)).toBeInTheDocument();
  });

  it('Features 16 & 19: ThreatIntelligencePage renders Scam Relationship Graph and Privacy-Protected Trend Map', async () => {
    render(<ThreatIntelligencePage language="en" />);

    await waitFor(() => {
      expect(screen.getByText(/Scam Relationship Graph/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/Verified shared domain\/host: fake-sbi-check\.xyz/i)).toBeInTheDocument();
    expect(screen.getByText(/Privacy-Protected Scam Trend Map/i)).toBeInTheDocument();
    expect(screen.getByText(/Zero GPS tracking/i)).toBeInTheDocument();
  });

  it('Feature 18: AssistantPage gracefully handles missing SpeechRecognition and enables voice dictation when supported', async () => {
    render(
      <AssistantPage
        language="en"
        attachedScanSummary={null}
        onClearAttachedScan={vi.fn()}
      />
    );

    await waitFor(() => {
      expect(
        screen.getByText(/Voice input unavailable in this browser — type normally\./i)
      ).toBeInTheDocument();
    });

    cleanup();

    const startMock = vi.fn();
    (window as unknown as Record<string, unknown>).SpeechRecognition = vi.fn().mockImplementation(() => ({
      lang: 'en-IN',
      interimResults: false,
      maxAlternatives: 1,
      onresult: null,
      onerror: null,
      onend: null,
      start: startMock,
      stop: vi.fn(),
    }));

    render(
      <AssistantPage
        language="en"
        attachedScanSummary={null}
        onClearAttachedScan={vi.fn()}
      />
    );

    await waitFor(() => {
      expect(screen.getByText(/Voice dictation ready \(en-IN\)/i)).toBeInTheDocument();
    });
    expect(screen.getByRole('button', { name: /Start voice dictation/i })).toBeInTheDocument();
  });

  it('Feature 20: AccessibilityProvider toggles root CSS classes and Easy-Read summary in ScanResultReport', () => {
    render(
      <AccessibilityProvider>
        <SettingsProfilePage language="en" onLanguageChange={vi.fn()} />
        <ScanResultReport result={SAMPLE_ANALYSIS} />
      </AccessibilityProvider>
    );

    expect(screen.queryByText(/Easy-Read Plain Summary/i)).not.toBeInTheDocument();

    fireEvent.click(screen.getByLabelText(/Large Text Mode/i));
    fireEvent.click(screen.getByLabelText(/High Contrast Theme/i));
    fireEvent.click(screen.getByLabelText(/Simplified Easy-Read Explanations/i));

    expect(document.documentElement.classList.contains('a11y-large-text')).toBe(true);
    expect(document.documentElement.classList.contains('a11y-high-contrast')).toBe(true);
    expect(document.documentElement.classList.contains('a11y-simplified')).toBe(true);
    expect(screen.getByText(/Easy-Read Plain Summary/i)).toBeInTheDocument();
  });
});
