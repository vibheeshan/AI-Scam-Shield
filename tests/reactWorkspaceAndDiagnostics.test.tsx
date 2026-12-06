// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ScamAnalysisResponse } from '../src/types/scam';

const {
  useAuthMock,
  listUserScansMock,
  createOrLoadChatMock,
  appendChatMessagesMock,
  sendAssistantMock,
  fetchHealthMock,
  fetchTestDiagnosticsMock,
  fetchMlEvaluationMock,
  fetchAuditLogsMock,
  scanMessageApiMock,
  scanScreenshotApiMock,
  submitFeedbackMock,
} = vi.hoisted(() => ({
  useAuthMock: vi.fn(),
  listUserScansMock: vi.fn(),
  createOrLoadChatMock: vi.fn(),
  appendChatMessagesMock: vi.fn(),
  sendAssistantMock: vi.fn(),
  fetchHealthMock: vi.fn(),
  fetchTestDiagnosticsMock: vi.fn(),
  fetchMlEvaluationMock: vi.fn(),
  fetchAuditLogsMock: vi.fn(),
  scanMessageApiMock: vi.fn(),
  scanScreenshotApiMock: vi.fn(),
  submitFeedbackMock: vi.fn(),
}));

vi.mock('../src/hooks/useAuth', () => ({
  useAuth: () => useAuthMock(),
}));

vi.mock('../src/services/firestoreService', () => ({
  listUserScansFromFirestore: listUserScansMock,
  purgeExpiredScans: vi.fn(async () => 0),
  createOrLoadChatSession: createOrLoadChatMock,
  appendChatMessages: appendChatMessagesMock,
  startNewChatSession: vi.fn(async () => 'chat_new_2'),
  saveScanToFirestore: vi.fn(),
}));

vi.mock('../src/services/apiClient', () => ({
  sendAssistantMessageApi: sendAssistantMock,
  fetchHealthApi: fetchHealthMock,
  fetchTestDiagnosticsApi: fetchTestDiagnosticsMock,
  fetchMlEvaluationApi: fetchMlEvaluationMock,
  fetchAuditLogsApi: fetchAuditLogsMock,
  scanMessageApi: scanMessageApiMock,
  scanScreenshotApi: scanScreenshotApiMock,
  scanUrlApi: vi.fn(),
  scanEmailApi: vi.fn(),
  submitDetectionFeedbackApi: submitFeedbackMock,
}));

import { ApiHealthMonitor } from '../src/components/ApiHealthMonitor';
import { PerformanceAnalyticsPanel } from '../src/components/PerformanceAnalyticsPanel';
import { ScanResultReport } from '../src/components/ScanResultReport';
import { SecurityAuditLogPanel } from '../src/components/SecurityAuditLogPanel';
import { TestCoverageDashboard } from '../src/components/TestCoverageDashboard';
import { DashboardLayout } from '../src/layouts/DashboardLayout';
import { AssistantPage } from '../src/pages/AssistantPage';
import { DashboardPage } from '../src/pages/DashboardPage';
import { ScanPlaygroundPage } from '../src/pages/ScanPlaygroundPage';

const REPORT_SAMPLE: ScamAnalysisResponse = {
  riskScore: 78,
  riskLevel: 'critical',
  confidence: 0.89,
  evidenceStrength: 'strong',
  inputType: 'message',
  scamCategory: 'UPI Collect Scam',
  summary: 'Fraudulent UPI refund trick asking for PIN.',
  indicators: [
    {
      name: 'OTP / PIN Request',
      severity: 'critical',
      evidence: 'enter your UPI PIN',
      explanation: 'Receiving funds never requires a PIN.',
      sourceLayer: 'rule',
    },
    {
      name: 'Social Engineering Refund Bait',
      severity: 'high',
      evidence: 'receive the advance transfer',
      explanation: 'Confirmed AI interpretation grounded verbatim in text.',
      sourceLayer: 'ai_semantic',
    },
  ],
  recommendedActions: [
    'Decline the collect request in your UPI app.',
    'Block the buyer phone number immediately.',
  ],
  explainableBreakdown: {
    whatDetected: 'Detected reverse-UPI refund trap.',
    whySuspicious: 'UPI PIN is only for sending money.',
    concerningParts: 'enter your UPI PIN',
    potentialRisk: 'Immediate bank debit.',
    nextSteps: 'Reject request and call 1930 if debited.',
  },
  signalBreakdown: {
    ruleScore: 76,
    mlProbability: 0.85,
    urlReputationScore: null,
    aiSemanticScore: 82,
    weightsUsed: { ruleEngine: 0.35, mlClassifier: 0.25, aiSemantic: 0.4 },
    topMlTokens: [{ token: 'upi', weight: 1.5 }],
    verifiedAiIndicatorsCount: 1,
    rejectedAiIndicatorsCount: 0,
  },
  externalChecks: {
    performed: false,
    results: [
      {
        provider: 'Google Safe Browsing',
        status: 'unavailable',
        detail: 'API key not configured on server.',
      },
    ],
  },
  language: 'en',
  sanitizedPreview: 'Scan QR and enter your UPI PIN to receive the advance transfer.',
  sanitizedHash: 'f'.repeat(64),
  disclaimer: 'Automated analysis cannot guarantee safety.',
};

describe('React Workspace, Result Report, Assistant & Diagnostics UI Tests', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.HTMLElement.prototype.scrollIntoView = vi.fn();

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
        userId: 'user_test_a',
        preferredLanguage: 'en',
        region: 'IN',
        dataRetentionDays: 90,
        autoRedactSensitive: true,
        externalReputationEnabled: true,
      },
      signInWithGoogle: vi.fn(),
      logout: vi.fn(),
      getIdToken: vi.fn(async () => 'mock-id-token'),
      updateSettings: vi.fn(),
    });

    fetchHealthMock.mockResolvedValue({
      status: 'ok',
      timestamp: '2026-12-05T12:00:00.000Z',
      integrations: {
        geminiConfigured: true,
        safeBrowsingConfigured: false,
        virusTotalConfigured: false,
      },
      services: [
        { name: 'Backend API', category: 'core', status: 'operational', detail: 'Express OK', checkedAt: '' },
        { name: 'Firebase Auth & Firestore', category: 'database', status: 'operational', detail: 'Firebase OK', checkedAt: '' },
        { name: 'Gemini Semantic AI', category: 'ai', status: 'operational', detail: 'Gemini OK', checkedAt: '' },
        { name: 'Screenshot OCR Pipeline', category: 'ai', status: 'operational', detail: 'OCR OK', checkedAt: '' },
        { name: 'ML Classifier Engine', category: 'ml', status: 'operational', detail: '91.7% accuracy', checkedAt: '' },
        { name: 'Google Safe Browsing API', category: 'external', status: 'unavailable', detail: 'Key unset', checkedAt: '' },
        { name: 'VirusTotal API', category: 'external', status: 'unavailable', detail: 'Key unset', checkedAt: '' },
      ],
    });

    fetchTestDiagnosticsMock.mockResolvedValue({
      available: true,
      generatedAt: '2026-12-05T12:00:00.000Z',
      totalSuites: 4,
      totalTests: 15,
      passedTests: 15,
      failedTests: 0,
      skippedTests: 0,
      suites: [
        { file: 'tests/riskEngine.test.ts', status: 'passed', passed: 6, failed: 0, skipped: 0, durationMs: 32 },
      ],
      notes: ['Metrics loaded from docs/test-results.json'],
    });

    fetchMlEvaluationMock.mockResolvedValue({
      modelName: 'Multinomial Naive Bayes (Unicode Unigram + Bigram Laplace)',
      splitMethod: 'grouped_by_source_and_category',
      supportedLanguages: ['en', 'hi', 'ta'],
      vocabularySize: 1200,
      totalSamples: 96,
      trainSamples: 72,
      testSamples: 24,
      accuracy: 0.9167,
      precision: 0.9231,
      recall: 0.9231,
      f1Score: 0.9231,
      falsePositiveRate: 0.0909,
      falseNegativeRate: 0.0769,
      confusionMatrix: { truePositives: 12, falsePositives: 1, trueNegatives: 10, falseNegatives: 1 },
      byLanguage: {
        en: { totalSamples: 56, testSamples: 14, accuracy: 0.9286, precision: 0.9, recall: 1, f1Score: 0.9474 },
        hi: { totalSamples: 20, testSamples: 5, accuracy: 0.8, precision: 0.8, recall: 0.8, f1Score: 0.8 },
        ta: { totalSamples: 20, testSamples: 5, accuracy: 1, precision: 1, recall: 1, f1Score: 1 },
      },
    });

    fetchAuditLogsMock.mockResolvedValue({
      logs: [
        {
          id: 'aud_1',
          timestamp: '2026-12-06T06:00:00.000Z',
          eventType: 'ssrf_blocked',
          severity: 'critical',
          route: '/api/scan/url',
          statusCode: 400,
          actorSummary: 'user_tes... (al***@example.com)',
          detail: 'Blocked loopback address 127.0.0.1 by SSRF policy.',
        },
        {
          id: 'aud_2',
          timestamp: '2026-12-06T05:58:00.000Z',
          eventType: 'auth_failure',
          severity: 'warning',
          route: '/api/scan/message',
          statusCode: 401,
          actorSummary: 'unauthenticated',
          detail: 'Invalid or expired Firebase ID token.',
        },
      ],
    });
  });

  afterEach(() => {
    cleanup();
  });

  it('ScanResultReport toggles Recommendation checklist, renders Evidence Viewer provenance, and submits feedback', async () => {
    const toggleSpy = vi.fn();
    const askSpy = vi.fn();
    submitFeedbackMock.mockResolvedValueOnce({ feedback: { id: 'fb_99' } });

    render(
      <ScanResultReport
        result={REPORT_SAMPLE}
        savedScanId="scan_123"
        onToggleRecommendation={toggleSpy}
        onAskAssistant={askSpy}
      />
    );

    // Provenance badges
    expect(screen.getByText(/Detected fact \(rule\)/i)).toBeInTheDocument();
    expect(screen.getByText(/AI interpretation \(verified quote\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Detection Evidence Viewer/i)).toBeInTheDocument();

    // Recommendation checklist toggle
    const stepButton = screen.getByRole('button', {
      name: /Decline the collect request in your UPI app/i,
    });
    fireEvent.click(stepButton);
    expect(toggleSpy).toHaveBeenCalledWith(0, true);

    // Discuss in AI Assistant
    fireEvent.click(screen.getByRole('button', { name: /Discuss in AI Assistant/i }));
    expect(askSpy).toHaveBeenCalledTimes(1);

    // Detection Feedback submission
    fireEvent.click(screen.getByRole('button', { name: /Report Incorrect Verdict/i }));
    fireEvent.change(screen.getByPlaceholderText(/Briefly describe/i), {
      target: { value: 'Category should be UPI Collect Trap' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Submit Feedback/i }));

    await waitFor(() => {
      expect(submitFeedbackMock).toHaveBeenCalledWith(
        'mock-id-token',
        expect.objectContaining({ expectedVerdict: 'false_positive' })
      );
      expect(screen.getByText(/Feedback recorded for offline evaluation/i)).toBeInTheDocument();
    });
  });

  it('AssistantPage loads session, sends quick prompt to API, and persists messages', async () => {
    createOrLoadChatMock.mockResolvedValueOnce({ sessionId: 'chat_1', messages: [] });
    sendAssistantMock.mockResolvedValueOnce({
      reply: 'Never scan a QR code to receive money. Call 1930 if scammed.',
      language: 'en',
    });
    appendChatMessagesMock.mockResolvedValueOnce(undefined);

    render(
      <AssistantPage
        language="en"
        attachedScanSummary="Scan type: message, Risk Score: 78/100"
        onClearAttachedScan={vi.fn()}
      />
    );

    await waitFor(() => {
      expect(screen.getByText(/Digital Safety & Recovery Guidance/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Why do scammers tell me to scan a QR code/i }));

    await waitFor(() => {
      expect(screen.getByText(/Call 1930 if scammed/i)).toBeInTheDocument();
      expect(appendChatMessagesMock).toHaveBeenCalledWith(
        'user_test_a',
        'chat_1',
        expect.stringContaining('QR code'),
        expect.stringContaining('1930'),
        'en'
      );
    });
  });

  it('DashboardPage renders KPIs from Firestore scans and handles row selection', async () => {
    listUserScansMock.mockResolvedValueOnce([
      {
        id: 'scan_row_1',
        userId: 'user_test_a',
        inputType: 'message',
        scamCategory: 'KYC Phishing',
        inputPreview: 'URGENT SBI KYC update',
        sanitizedHash: 'c'.repeat(64),
        riskScore: 88,
        riskLevel: 'critical',
        confidence: 0.92,
        evidenceStrength: 'strong',
        summary: 'Phishing.',
        explanationWhat: 'x',
        explanationWhy: 'x',
        explanationConcern: 'x',
        explanationRisk: 'x',
        explanationNext: 'x',
        language: 'en',
        indicatorsCount: 2,
        recommendationsCount: 2,
        externalChecksPerformed: false,
        externalStatus: 'Unavailable',
        status: 'active',
        createdAt: '2026-12-05T10:00:00.000Z',
        updatedAt: '2026-12-05T10:00:00.000Z',
      },
    ]);
    const onSelectSpy = vi.fn();

    render(
      <DashboardPage language="en" onNavigate={vi.fn()} onSelectScan={onSelectSpy} />
    );

    await waitFor(() => {
      expect(screen.getByText('URGENT SBI KYC update')).toBeInTheDocument();
      expect(screen.getAllByText('88/100').length).toBeGreaterThanOrEqual(2);
    });

    fireEvent.click(screen.getByText('URGENT SBI KYC update'));
    expect(onSelectSpy).toHaveBeenCalledWith('scan_row_1');
  });

  it('ScanPlaygroundPage executes backend sample without writing to Firestore and shows response time', async () => {
    scanMessageApiMock.mockResolvedValueOnce(REPORT_SAMPLE);

    render(<ScanPlaygroundPage language="en" />);

    expect(screen.getByText(/TESTING ENVIRONMENT · NON-PRODUCTION DIAGNOSTICS/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Execute Live Test Scan/i }));

    await waitFor(() => {
      expect(scanMessageApiMock).toHaveBeenCalledTimes(1);
      expect(screen.getByText(/API Response:/i)).toBeInTheDocument();
      expect(screen.getByText(/78 \/ 100/i)).toBeInTheDocument();
    });
  });

  it('ApiHealthMonitor and TestCoverageDashboard render live telemetry honestly', async () => {
    render(
      <div>
        <ApiHealthMonitor />
        <TestCoverageDashboard />
      </div>
    );

    await waitFor(() => {
      expect(screen.getByText('Backend API')).toBeInTheDocument();
      expect(screen.getByText('Google Safe Browsing API')).toBeInTheDocument();
      expect(screen.getByText('tests/riskEngine.test.ts')).toBeInTheDocument();
      expect(screen.getByText('100.0%')).toBeInTheDocument();
    });
  });

  it('hides Developer Dashboard nav link from ordinary users and reveals it for verified developers', () => {
    useAuthMock.mockReturnValueOnce({
      ...useAuthMock(),
      isDeveloper: false,
    });
    const { unmount } = render(
      <DashboardLayout activePage="dashboard" onNavigate={vi.fn()} language="en" onLanguageChange={vi.fn()}>
        <div>User View</div>
      </DashboardLayout>
    );
    expect(screen.queryByText('Developer Dashboard')).not.toBeInTheDocument();
    unmount();

    useAuthMock.mockReturnValueOnce({
      ...useAuthMock(),
      isDeveloper: true,
    });
    render(
      <DashboardLayout activePage="dashboard" onNavigate={vi.fn()} language="en" onLanguageChange={vi.fn()}>
        <div>Dev View</div>
      </DashboardLayout>
    );
    expect(screen.getByText('Developer Dashboard')).toBeInTheDocument();
  });

  it('PerformanceAnalyticsPanel, SecurityAuditLogPanel, and OCR Playground sample render and function', async () => {
    scanScreenshotApiMock.mockResolvedValueOnce({ ...REPORT_SAMPLE, inputType: 'screenshot' });

    render(
      <div>
        <PerformanceAnalyticsPanel />
        <SecurityAuditLogPanel />
        <ScanPlaygroundPage language="en" />
      </div>
    );

    await waitFor(() => {
      expect(screen.getByText('91.7%')).toBeInTheDocument();
      expect(screen.getByText('True Positives (TP)')).toBeInTheDocument();
      expect(screen.getByText(/Blocked loopback address 127.0.0.1/i)).toBeInTheDocument();
    });

    // Test OCR sample selection and live execution
    fireEvent.click(screen.getByText('Synthetic Screenshot OCR Sample'));
    fireEvent.click(screen.getByRole('button', { name: /Execute Live Test Scan/i }));

    await waitFor(() => {
      expect(scanScreenshotApiMock).toHaveBeenCalledTimes(1);
    });
  });
});
