// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ScamAnalysisResponse } from '../src/types/scam';

const {
  useAuthMock,
  scanMessageApiMock,
  scanUrlApiMock,
  scanEmailApiMock,
  scanScreenshotApiMock,
  scanQrApiMock,
  scanDocumentApiMock,
  saveScanToFirestoreMock,
  toggleRecommendationMock,
} = vi.hoisted(() => ({
  useAuthMock: vi.fn(),
  scanMessageApiMock: vi.fn(),
  scanUrlApiMock: vi.fn(),
  scanEmailApiMock: vi.fn(),
  scanScreenshotApiMock: vi.fn(),
  scanQrApiMock: vi.fn(),
  scanDocumentApiMock: vi.fn(),
  saveScanToFirestoreMock: vi.fn(),
  toggleRecommendationMock: vi.fn(async () => undefined),
}));

vi.mock('../src/hooks/useAuth', () => ({
  useAuth: () => useAuthMock(),
}));

vi.mock('../src/services/apiClient', () => ({
  scanMessageApi: scanMessageApiMock,
  scanUrlApi: scanUrlApiMock,
  scanEmailApi: scanEmailApiMock,
  scanScreenshotApi: scanScreenshotApiMock,
  scanQrApi: scanQrApiMock,
  scanDocumentApi: scanDocumentApiMock,
  submitDetectionFeedbackApi: vi.fn(async () => ({
    feedback: { id: 'fb_test_1' },
  })),
}));

vi.mock('../src/services/firestoreService', () => ({
  saveScanToFirestore: saveScanToFirestoreMock,
  toggleRecommendationCompleted: toggleRecommendationMock,
  getRecommendationDocId: (index: number) => `rec_step_${index + 1}`,
}));

import { AuthGateCard } from '../src/components/AuthGateCard';
import { DocumentAnalyzerPage } from '../src/pages/DocumentAnalyzerPage';
import { EmailAnalyzerPage } from '../src/pages/EmailAnalyzerPage';
import { MessageScannerPage } from '../src/pages/MessageScannerPage';
import { QrScannerPage } from '../src/pages/QrScannerPage';
import { ScreenshotAnalyzerPage } from '../src/pages/ScreenshotAnalyzerPage';
import { UrlScannerPage } from '../src/pages/UrlScannerPage';

const SAMPLE_ANALYSIS: ScamAnalysisResponse = {
  riskScore: 84,
  riskLevel: 'critical',
  confidence: 0.91,
  evidenceStrength: 'strong',
  inputType: 'message',
  scamCategory: 'KYC Phishing',
  summary: 'Urgent bank suspension lure requesting OTP.',
  indicators: [
    {
      name: 'Credential Harvest Prompt',
      severity: 'critical',
      evidence: 'share the 6-digit OTP',
      explanation: 'Banks never ask for OTPs via SMS links.',
      sourceLayer: 'rule',
    },
  ],
  recommendedActions: [
    'Do not click the embedded link.',
    'Call official bank support.',
  ],
  explainableBreakdown: {
    whatDetected: 'Detected KYC threat.',
    whySuspicious: 'Asks for OTP.',
    concerningParts: 'share the 6-digit OTP',
    potentialRisk: 'Account takeover.',
    nextSteps: 'Verify through official app.',
  },
  signalBreakdown: {
    ruleScore: 80,
    mlProbability: 0.9,
    urlReputationScore: 70,
    aiSemanticScore: 88,
    weightsUsed: { ruleEngine: 0.32, mlClassifier: 0.23, aiSemantic: 0.33, embeddedUrl: 0.12 },
    topMlTokens: [{ token: 'otp', weight: 1.42 }],
    verifiedAiIndicatorsCount: 0,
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
  sanitizedPreview: 'URGENT share the 6-digit OTP at http://sbi-kyc-update.xyz',
  sanitizedHash: 'a'.repeat(64),
  disclaimer: 'Automated analysis cannot guarantee safety.',
};

describe('React Scanner & Authentication UI Tests', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    URL.createObjectURL = vi.fn(() => 'blob:mock-preview-url');
    URL.revokeObjectURL = vi.fn();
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
    saveScanToFirestoreMock.mockResolvedValue('scan_saved_001');
  });

  afterEach(() => {
    cleanup();
  });

  it('AuthGateCard renders sign-in CTA, triggers Google auth, and displays auth errors', () => {
    const signInSpy = vi.fn();
    useAuthMock.mockReturnValueOnce({
      user: null,
      signingIn: false,
      authError: 'Popup closed by user.',
      signInWithGoogle: signInSpy,
    });

    render(<AuthGateCard language="en" />);
    expect(screen.getByText('Popup closed by user.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Sign in with Google/i }));
    expect(signInSpy).toHaveBeenCalledTimes(1);
  });

  it('MessageScannerPage validates short input, handles API errors, and renders report on success', async () => {
    render(<MessageScannerPage language="en" onAskAssistant={vi.fn()} />);

    // Short validation error
    fireEvent.click(screen.getByRole('button', { name: /Run Security Analysis/i }));
    expect(screen.getByText(/at least 5 characters/i)).toBeInTheDocument();

    // Load preset and simulate backend failure
    fireEvent.click(screen.getByRole('button', { name: /Bank KYC Phishing SMS/i }));
    scanMessageApiMock.mockRejectedValueOnce(new Error('Upstream AI quota temporarily reached.'));
    fireEvent.click(screen.getByRole('button', { name: /Run Security Analysis/i }));

    await waitFor(() => {
      expect(screen.getByText(/Upstream AI quota temporarily reached/i)).toBeInTheDocument();
    });

    // Success run
    scanMessageApiMock.mockResolvedValueOnce(SAMPLE_ANALYSIS);
    fireEvent.click(screen.getByRole('button', { name: /Run Security Analysis/i }));

    await waitFor(() => {
      expect(screen.getByText('84')).toBeInTheDocument();
      expect(screen.getAllByText(/Credential Harvest Prompt/i).length).toBeGreaterThanOrEqual(2);
      expect(saveScanToFirestoreMock).toHaveBeenCalledWith('user_test_a', SAMPLE_ANALYSIS);
    });

    // Wait for savedScanId state to propagate so live checklist toggles persist directly to Firestore
    await waitFor(() => {
      expect(screen.getByText(/Saved to Vault · scan_saved_001/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Do not click the embedded link\./i }));
    expect(toggleRecommendationMock).toHaveBeenCalledWith('scan_saved_001', 'rec_step_1', true);
  });

  it('UrlScannerPage validates empty URL, loads preset, and renders inspection results', async () => {
    scanUrlApiMock.mockResolvedValueOnce({
      ...SAMPLE_ANALYSIS,
      inputType: 'url',
      urlInspection: {
        submittedUrl: 'http://paypa1-security-check.xyz/login/verify',
        normalizedUrl: 'http://paypa1-security-check.xyz/login/verify',
        hostname: 'paypa1-security-check.xyz',
        isHttps: false,
        statusCode: 200,
        redirectChain: ['http://paypa1-security-check.xyz/login/verify'],
        finalUrl: 'http://paypa1-security-check.xyz/login/verify',
        lookalikeTarget: 'paypal',
        resolvedIps: ['93.184.216.34'],
        inspectionError: null,
      },
    });

    render(<UrlScannerPage language="en" onAskAssistant={vi.fn()} />);

    fireEvent.click(screen.getByRole('button', { name: /Inspect URL Safely/i }));
    expect(screen.getByText(/Please enter a website URL/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Lookalike Phishing URL/i }));
    fireEvent.click(screen.getByRole('button', { name: /Inspect URL Safely/i }));

    await waitFor(() => {
      expect(screen.getAllByText(/paypa1-security-check\.xyz/i).length).toBeGreaterThan(0);
      expect(screen.getByText(/93\.184\.216\.34/)).toBeInTheDocument();
    });
  });

  it('EmailAnalyzerPage validates minimum body length, loads preset, and submits attachment metadata', async () => {
    scanEmailApiMock.mockResolvedValueOnce({ ...SAMPLE_ANALYSIS, inputType: 'email' });

    render(<EmailAnalyzerPage language="en" onAskAssistant={vi.fn()} />);

    fireEvent.click(screen.getByRole('button', { name: /Analyze Email/i }));
    expect(screen.getByText(/at least 10 characters of email body/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Load Phishing Email Example/i }));
    fireEvent.click(screen.getByRole('button', { name: /Analyze Email/i }));

    await waitFor(() => {
      expect(scanEmailApiMock).toHaveBeenCalledWith(
        'mock-id-token',
        expect.objectContaining({
          senderEmail: 'hdfc.kyc.compliance.desk@gmail.com',
          attachmentNames: ['KYC_Update_Form.html.zip', 'Penalty_Invoice.apk'],
        })
      );
      expect(screen.getByText(/Saved to Vault/i)).toBeInTheDocument();
    });
  });

  it('ScreenshotAnalyzerPage rejects invalid file types and analyzes valid PNG uploads', async () => {
    scanScreenshotApiMock.mockResolvedValueOnce({
      ...SAMPLE_ANALYSIS,
      inputType: 'screenshot',
      extractedText: 'Extracted OCR suspicious text share the 6-digit OTP',
    });

    const { container, unmount } = render(
      <ScreenshotAnalyzerPage language="en" onAskAssistant={vi.fn()} />
    );

    const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;
    expect(fileInput).toBeTruthy();

    // Disallowed MIME rejection
    const pdfFile = new File(['%PDF-1.4'], 'doc.pdf', { type: 'application/pdf' });
    fireEvent.change(fileInput, { target: { files: [pdfFile] } });
    expect(screen.getByText(/Only PNG, JPG, and JPEG screenshots are supported/i)).toBeInTheDocument();

    // Valid PNG upload + analyze
    const pngFile = new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], 'scam.png', {
      type: 'image/png',
    });
    fireEvent.change(fileInput, { target: { files: [pngFile] } });
    expect(screen.getByText('scam.png')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Extract Text & Analyze/i }));

    await waitFor(() => {
      expect(scanScreenshotApiMock).toHaveBeenCalledTimes(1);
      expect(screen.getByText(/Detection Evidence Viewer/i)).toBeInTheDocument();
    });

    unmount();
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:mock-preview-url');
  });

  it('QrScannerPage validates image file types and renders decoded QR payload card on success', async () => {
    scanQrApiMock.mockResolvedValueOnce({
      ...SAMPLE_ANALYSIS,
      inputType: 'qr',
      qrDetails: {
        decodedPayload: 'upi://pay?pa=refund@okicici&am=4999&tn=Claim%20Refund',
        payloadType: 'upi',
        upiDetails: {
          payeeAddress: 'refund@okicici',
          payeeName: 'Prize Refund',
          amount: '4999',
          note: 'Claim Refund',
        },
        neverOpenedNotice: 'QR payload was decoded strictly offline in memory.',
      },
    });

    const { container } = render(<QrScannerPage language="en" onAskAssistant={vi.fn()} />);
    const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;

    const badFile = new File(['hello'], 'not-image.txt', { type: 'text/plain' });
    fireEvent.change(fileInput, { target: { files: [badFile] } });
    expect(screen.getByText(/Only PNG, JPG, and JPEG QR code images are supported/i)).toBeInTheDocument();

    const qrPng = new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], 'upi-qr.png', {
      type: 'image/png',
    });
    fireEvent.change(fileInput, { target: { files: [qrPng] } });
    fireEvent.click(screen.getByRole('button', { name: /Decode & Inspect QR/i }));

    await waitFor(() => {
      expect(scanQrApiMock).toHaveBeenCalledTimes(1);
      expect(screen.getByText(/Decoded QR Payload/i)).toBeInTheDocument();
      expect(screen.getByText('refund@okicici')).toBeInTheDocument();
    });
  });

  it('DocumentAnalyzerPage loads synthetic suspicious invoice sample and displays forensic anomalies', async () => {
    scanDocumentApiMock.mockResolvedValueOnce({
      ...SAMPLE_ANALYSIS,
      inputType: 'document',
      documentDetails: {
        fileName: 'fake-norton-renewal-invoice.txt',
        mimeType: 'text/plain',
        extractionMethod: 'utf8_text',
        extractedLength: 312,
        anomalies: [
          'Corporate/authority document requests payment to personal-style UPI handle (billing-desk91@okicici).',
        ],
      },
    });

    render(<DocumentAnalyzerPage language="en" onAskAssistant={vi.fn()} />);
    fireEvent.click(screen.getByRole('button', { name: /Load Suspicious Renewal Invoice Sample/i }));
    expect(screen.getByText('fake-norton-renewal-invoice.txt')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Analyze Document Forensics/i }));
    await waitFor(() => {
      expect(scanDocumentApiMock).toHaveBeenCalledTimes(1);
      expect(screen.getByText(/Document & Invoice Forensics/i)).toBeInTheDocument();
      expect(screen.getByText(/personal-style UPI handle/i)).toBeInTheDocument();
    });
  });
});
