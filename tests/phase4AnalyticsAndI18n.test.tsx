// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { EvaluationMetrics } from '../ml/evaluation/evaluate';
import type { PersistedScanRecord, ScamAnalysisResponse } from '../src/types/scam';
import { filterScansByDateRange } from '../src/utils/scanFilters';

const {
  useAuthMock,
  listUserScansMock,
  getScanDetailsMock,
  deleteScanMock,
  fetchCommonIndicatorsMock,
  fetchMlEvaluationMock,
} = vi.hoisted(() => ({
  useAuthMock: vi.fn(),
  listUserScansMock: vi.fn(),
  getScanDetailsMock: vi.fn(),
  deleteScanMock: vi.fn(),
  fetchCommonIndicatorsMock: vi.fn(),
  fetchMlEvaluationMock: vi.fn(),
}));

vi.mock('recharts', async () => {
  const actual = await vi.importActual<typeof import('recharts')>('recharts');
  return {
    ...actual,
    ResponsiveContainer: ({ children }: { children: ReactNode }) => (
      <div data-testid="mock-responsive-container" style={{ width: 600, height: 240 }}>
        {children}
      </div>
    ),
  };
});

vi.mock('../src/hooks/useAuth', () => ({
  useAuth: () => useAuthMock(),
}));

vi.mock('../src/services/firestoreService', () => ({
  listUserScansFromFirestore: listUserScansMock,
  getScanDetailsFromFirestore: getScanDetailsMock,
  deleteScanFromFirestore: deleteScanMock,
  toggleRecommendationCompleted: vi.fn(async () => undefined),
  fetchCommonIndicatorsForScans: fetchCommonIndicatorsMock,
  purgeExpiredScans: vi.fn(async () => 0),
}));

vi.mock('../src/services/apiClient', () => ({
  fetchMlEvaluationApi: fetchMlEvaluationMock,
  submitDetectionFeedbackApi: vi.fn(async () => ({ feedback: { id: 'fb_1' } })),
}));

import { ScanResultReport } from '../src/components/ScanResultReport';
import { DashboardPage } from '../src/pages/DashboardPage';
import { ScanHistoryPage } from '../src/pages/ScanHistoryPage';
import { ThreatIntelligencePage } from '../src/pages/ThreatIntelligencePage';

function makeScan(overrides: Partial<PersistedScanRecord> & { id: string }): PersistedScanRecord {
  return {
    userId: 'user_test_a',
    inputType: 'message',
    scamCategory: 'KYC Phishing',
    inputPreview: 'URGENT KYC suspension notice',
    sanitizedHash: 'a'.repeat(64),
    riskScore: 84,
    riskLevel: 'critical',
    confidence: 0.91,
    evidenceStrength: 'strong',
    summary: 'Suspicious banking message.',
    explanationWhat: 'KYC alert detected.',
    explanationWhy: 'Urgent link + OTP request.',
    explanationConcern: 'share OTP',
    explanationRisk: 'Account compromise.',
    explanationNext: 'Call official bank.',
    language: 'en',
    indicatorsCount: 2,
    recommendationsCount: 2,
    externalChecksPerformed: false,
    externalStatus: 'Unavailable',
    status: 'active',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    ...overrides,
  };
}

const MOCK_ML_METRICS: EvaluationMetrics = {
  modelName: 'Multinomial Naive Bayes (Unicode Unigram+Bigram Laplace)',
  splitMethod: 'grouped_by_source_and_category',
  totalSamples: 312,
  trainSamples: 230,
  testSamples: 82,
  vocabularySize: 1994,
  supportedLanguages: ['en', 'hi', 'ta'],
  accuracy: 0.9024,
  precision: 0.9231,
  recall: 0.878,
  f1Score: 0.9,
  falsePositiveRate: 0.0732,
  falseNegativeRate: 0.122,
  confusionMatrix: {
    truePositives: 36,
    falsePositives: 3,
    trueNegatives: 38,
    falseNegatives: 5,
  },
  byLanguage: {
    en: { totalSamples: 180, testSamples: 46, accuracy: 0.913, precision: 0.913, recall: 0.913, f1Score: 0.913 },
    hi: { totalSamples: 66, testSamples: 18, accuracy: 0.8889, precision: 0.8889, recall: 0.8889, f1Score: 0.8889 },
    ta: { totalSamples: 66, testSamples: 18, accuracy: 0.8889, precision: 1.0, recall: 0.7778, f1Score: 0.875 },
  },
};

describe('Phase 4 Analytics, Date Filtering, Common Indicators & Localization Tests', () => {
  const now = Date.parse('2026-12-06T12:00:00.000Z');
  const SAMPLE_SCANS: PersistedScanRecord[] = [
    makeScan({
      id: 'scan_recent',
      inputType: 'message',
      scamCategory: 'KYC Phishing',
      inputPreview: 'Recent SBI OTP alert',
      riskLevel: 'critical',
      riskScore: 88,
      createdAt: '2026-12-04T10:00:00.000Z',
    }),
    makeScan({
      id: 'scan_mid',
      inputType: 'url',
      scamCategory: 'Lookalike Domain',
      inputPreview: 'http://paypa1-check.xyz',
      riskLevel: 'high',
      riskScore: 68,
      createdAt: '2026-11-20T10:00:00.000Z',
    }),
    makeScan({
      id: 'scan_old',
      inputType: 'email',
      scamCategory: 'Safe Notice',
      inputPreview: 'Monthly library newsletter',
      riskLevel: 'low',
      riskScore: 10,
      createdAt: '2026-10-01T10:00:00.000Z',
    }),
  ];

  beforeEach(() => {
    vi.clearAllMocks();
    useAuthMock.mockReturnValue({
      user: { uid: 'user_test_a', displayName: 'Alice', email: 'alice@example.com' },
      authReady: true,
      getIdToken: vi.fn(async () => 'mock-token'),
    });
    listUserScansMock.mockResolvedValue(SAMPLE_SCANS);
    fetchMlEvaluationMock.mockResolvedValue(MOCK_ML_METRICS);
    fetchCommonIndicatorsMock.mockResolvedValue([
      { name: 'Credential Harvest Prompt', severity: 'critical', count: 3 },
      { name: 'Suspicious Unencrypted HTTP Link', severity: 'medium', count: 2 },
    ]);
  });

  afterEach(() => {
    cleanup();
  });

  it('filterScansByDateRange handles all, 7d, 30d, and custom inclusive date bounds', () => {
    expect(filterScansByDateRange(SAMPLE_SCANS, { preset: 'all', nowMs: now })).toHaveLength(3);
    expect(filterScansByDateRange(SAMPLE_SCANS, { preset: '7d', nowMs: now }).map((s) => s.id)).toEqual([
      'scan_recent',
    ]);
    expect(filterScansByDateRange(SAMPLE_SCANS, { preset: '30d', nowMs: now }).map((s) => s.id)).toEqual([
      'scan_recent',
      'scan_mid',
    ]);
    expect(
      filterScansByDateRange(SAMPLE_SCANS, {
        preset: 'custom',
        startDate: '2026-11-01',
        endDate: '2026-11-30',
        nowMs: now,
      }).map((s) => s.id)
    ).toEqual(['scan_mid']);
  });

  it('ScanHistoryPage filters saved records by type, search, and custom date range', async () => {
    render(<ScanHistoryPage language="en" />);

    await waitFor(() => {
      expect(screen.getByText('Recent SBI OTP alert')).toBeInTheDocument();
      expect(screen.getByText('http://paypa1-check.xyz')).toBeInTheDocument();
      expect(screen.getByText('Monthly library newsletter')).toBeInTheDocument();
    });

    // Switch to custom date range covering only November 2026
    fireEvent.click(screen.getByRole('button', { name: /^Custom$/i }));
    fireEvent.change(screen.getByLabelText('History start date'), { target: { value: '2026-11-01' } });
    fireEvent.change(screen.getByLabelText('History end date'), { target: { value: '2026-11-30' } });

    expect(screen.getByText('http://paypa1-check.xyz')).toBeInTheDocument();
    expect(screen.queryByText('Recent SBI OTP alert')).not.toBeInTheDocument();
    expect(screen.queryByText('Monthly library newsletter')).not.toBeInTheDocument();

    // Clear dates restores all 3, then filter by URL type + search
    fireEvent.click(screen.getByRole('button', { name: /Clear dates/i }));
    expect(screen.getByText('Saved Records (3)')).toBeInTheDocument();

    fireEvent.change(screen.getByPlaceholderText(/Search by preview or category/i), {
      target: { value: 'library' },
    });
    expect(screen.getByText('Monthly library newsletter')).toBeInTheDocument();
    expect(screen.queryByText('Recent SBI OTP alert')).not.toBeInTheDocument();
  });

  it('ThreatIntelligencePage renders Common Warning Indicators, date filter, and EN/HI/TA ML card', async () => {
    render(<ThreatIntelligencePage language="en" />);

    await waitFor(() => {
      expect(screen.getByText('Common Warning Indicators')).toBeInTheDocument();
      expect(screen.getByText('Credential Harvest Prompt')).toBeInTheDocument();
      expect(screen.getByText('Suspicious Unencrypted HTTP Link')).toBeInTheDocument();
      expect(screen.getByText('3 scans')).toBeInTheDocument();
      expect(screen.getByText('English (EN)')).toBeInTheDocument();
      expect(screen.getByText('Hindi (HI)')).toBeInTheDocument();
      expect(screen.getByText('Tamil (TA)')).toBeInTheDocument();
    });

    // Apply custom range selecting October 2026 only -> 1 scan
    fireEvent.click(screen.getByRole('button', { name: /^Custom$/i }));
    fireEvent.change(screen.getByLabelText('Intelligence start date'), { target: { value: '2026-09-25' } });
    fireEvent.change(screen.getByLabelText('Intelligence end date'), { target: { value: '2026-10-15' } });

    await waitFor(() => {
      expect(screen.getByText('1 scans')).toBeInTheDocument();
      expect(fetchCommonIndicatorsMock).toHaveBeenLastCalledWith(
        'user_test_a',
        expect.arrayContaining([expect.objectContaining({ id: 'scan_old' })])
      );
    });
  });

  it('DashboardPage and ScanResultReport render Hindi and Tamil localized headers and risk labels', async () => {
    const { rerender } = render(
      <DashboardPage language="hi" onNavigate={vi.fn()} onSelectScan={vi.fn()} />
    );

    await waitFor(() => {
      expect(screen.getByText('सुरक्षा अवलोकन')).toBeInTheDocument();
      expect(screen.getByText(/गंभीर जोखिम/)).toBeInTheDocument();
      expect(screen.getByText('Recent SBI OTP alert')).toBeInTheDocument();
      expect(screen.getByText('Monthly library newsletter')).toBeInTheDocument();
    });

    // Apply custom date range filtering on DashboardPage
    fireEvent.click(screen.getByRole('button', { name: /^Custom$/i }));
    fireEvent.change(screen.getByLabelText('Dashboard start date'), { target: { value: '2026-11-01' } });
    fireEvent.change(screen.getByLabelText('Dashboard end date'), { target: { value: '2026-11-30' } });

    expect(screen.getByText('http://paypa1-check.xyz')).toBeInTheDocument();
    expect(screen.queryByText('Recent SBI OTP alert')).not.toBeInTheDocument();
    expect(screen.queryByText('Monthly library newsletter')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /All Time/i }));

    rerender(<DashboardPage language="ta" onNavigate={vi.fn()} onSelectScan={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByText('பாதுகாப்பு சுருக்கம்')).toBeInTheDocument();
      expect(screen.getByText(/மிக அதிக ஆபத்து/)).toBeInTheDocument();
    });

    const tamilReport: ScamAnalysisResponse = {
      riskScore: 82,
      riskLevel: 'critical',
      confidence: 0.9,
      evidenceStrength: 'strong',
      inputType: 'message',
      scamCategory: 'OTP Fraud',
      summary: 'Suspicious Tamil OTP message.',
      indicators: [],
      recommendedActions: ['Verify with bank'],
      explainableBreakdown: {
        whatDetected: 'OTP trap',
        whySuspicious: 'Asks for OTP',
        concerningParts: 'OTP',
        potentialRisk: 'Financial theft',
        nextSteps: 'Call 1930',
      },
      signalBreakdown: {
        ruleScore: 80,
        mlProbability: 0.9,
        urlReputationScore: null,
        aiSemanticScore: 80,
        weightsUsed: { ruleEngine: 0.35, mlClassifier: 0.25, aiSemantic: 0.4 },
        topMlTokens: [],
      },
      externalChecks: { performed: false, results: [] },
      language: 'ta',
      sanitizedPreview: 'OTP',
      sanitizedHash: 'b'.repeat(64),
      disclaimer: 'Check carefully.',
    };

    render(<ScanResultReport result={tamilReport} />);
    expect(screen.getByText(/மிக அதிக ஆபத்து \(75–100\)/)).toBeInTheDocument();
  });
});
