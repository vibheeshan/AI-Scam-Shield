import { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Clock,
  FileCheck2,
  FlaskConical,
  Loader2,
  Play,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { ApiHealthMonitor } from '../components/ApiHealthMonitor';
import { AuthGateCard } from '../components/AuthGateCard';
import { DetectionEvidenceViewer } from '../components/DetectionEvidenceViewer';
import { DetectionFeedbackPanel } from '../components/DetectionFeedbackPanel';
import { PerformanceAnalyticsPanel } from '../components/PerformanceAnalyticsPanel';
import { SecurityAuditLogPanel } from '../components/SecurityAuditLogPanel';
import { TestCoverageDashboard } from '../components/TestCoverageDashboard';
import { useAuth } from '../hooks/useAuth';
import {
  scanEmailApi,
  scanMessageApi,
  scanScreenshotApi,
  scanUrlApi,
} from '../services/apiClient';
import type { ScamAnalysisResponse, SupportedLanguage } from '../types/scam';
import { RISK_META } from '../utils/i18n';

interface PlaygroundSample {
  id: string;
  label: string;
  classification: 'legitimate' | 'suspicious';
  kind: 'message' | 'url' | 'email' | 'screenshot';
  description: string;
  payload: {
    text?: string;
    contextType?: 'sms' | 'whatsapp' | 'job_offer' | 'shopping' | 'payment' | 'general';
    url?: string;
    subject?: string;
    senderName?: string;
    senderEmail?: string;
    attachmentNames?: string[];
    body?: string;
    ocrBannerText?: string;
  };
}

type DevTabId = 'playground' | 'health' | 'performance' | 'audit' | 'tests';

const DEV_TABS: Array<{
  id: DevTabId;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'playground', label: 'Playground & Evidence', icon: FlaskConical },
  { id: 'health', label: 'API Health Monitor', icon: Activity },
  { id: 'performance', label: 'Performance Analytics', icon: BarChart3 },
  { id: 'audit', label: 'Security Audit Log', icon: ShieldAlert },
  { id: 'tests', label: 'Test Reports', icon: FileCheck2 },
];

const PLAYGROUND_SAMPLES: PlaygroundSample[] = [
  {
    id: 'legit-campus',
    label: 'Legitimate University Notice',
    classification: 'legitimate',
    kind: 'message',
    description: 'Clean academic reminder with no links, urgency threats, or credential prompts.',
    payload: {
      contextType: 'general',
      text: 'Reminder: Cybersecurity seminar slides for Module 4 are posted on the university portal. Submit team abstracts by Friday 5:00 PM.',
    },
  },
  {
    id: 'legit-url',
    label: 'Legitimate Official Docs URL',
    classification: 'legitimate',
    kind: 'url',
    description: 'Official public HTTPS documentation domain without lookalike patterns.',
    payload: {
      url: 'https://www.typescriptlang.org/docs/',
    },
  },
  {
    id: 'scam-kyc',
    label: 'Synthetic KYC Phishing SMS',
    classification: 'suspicious',
    kind: 'message',
    description: 'Simulated bank KYC suspension urgency combined with lookalike HTTP URL and OTP prompt.',
    payload: {
      contextType: 'sms',
      text: 'URGENT: Your SBI bank account will be blocked in 2 hours due to incomplete KYC. Update immediately at http://sbi-kyc-update.xyz/login and enter 6-digit OTP.',
    },
  },
  {
    id: 'scam-url',
    label: 'Synthetic Lookalike Domain URL',
    classification: 'suspicious',
    kind: 'url',
    description: 'Unencrypted HTTP lookalike domain impersonating PayPal on high-abuse .xyz TLD.',
    payload: {
      url: 'http://paypa1-security-check.xyz/login/verify',
    },
  },
  {
    id: 'scam-email',
    label: 'Synthetic Impersonation Email + APK',
    classification: 'suspicious',
    kind: 'email',
    description: 'Display-name bank spoof sent from free webmail with dangerous .apk attachment.',
    payload: {
      senderName: 'HDFC Compliance Desk',
      senderEmail: 'hdfc.compliance.alert@gmail.com',
      subject: 'FINAL NOTICE: Account Freeze in 12 Hours',
      attachmentNames: ['Verification_Update.apk'],
      body: 'Your account access is restricted. Install Verification_Update.apk or verify your PAN and netbanking password at http://hdfc-verify-kyc.click.',
    },
  },
  {
    id: 'scam-ocr',
    label: 'Synthetic Screenshot OCR Sample',
    classification: 'suspicious',
    kind: 'screenshot',
    description: 'Generates an in-memory PNG screenshot and sends it to POST /api/scan/screenshot for Vision OCR testing.',
    payload: {
      ocrBannerText: 'PhonePe Refund Notice: Enter UPI PIN 4488 to receive Rs 12,500 at http://upi-refund-claim.xyz',
    },
  },
];

async function createSyntheticPngSample(bannerText: string): Promise<File> {
  if (typeof document !== 'undefined') {
    const canvas = document.createElement('canvas');
    canvas.width = 760;
    canvas.height = 220;
    const ctx = canvas.getContext('2d');
    if (ctx) {
      ctx.fillStyle = '#0f172a';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.fillStyle = '#38bdf8';
      ctx.font = 'bold 20px monospace';
      ctx.fillText('SYNTHETIC OCR TEST SAMPLE', 28, 46);
      ctx.fillStyle = '#f8fafc';
      ctx.font = '18px sans-serif';
      ctx.fillText(bannerText.slice(0, 68), 28, 102);
      if (bannerText.length > 68) {
        ctx.fillText(bannerText.slice(68, 136), 28, 136);
      }

      const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, 'image/png'));
      if (blob) {
        return new File([blob], 'synthetic-ocr-sample.png', { type: 'image/png' });
      }
    }
  }

  // Fallback valid PNG signature bytes for headless DOM tests without canvas PNG encoder
  const minimalPng = new Uint8Array([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xde,
  ]);
  return new File([minimalPng], 'synthetic-ocr-sample.png', { type: 'image/png' });
}

export function ScanPlaygroundPage({ language }: { language: SupportedLanguage }) {
  const { user, settings, getIdToken } = useAuth();
  const [activeTab, setActiveTab] = useState<DevTabId>('playground');
  const [selectedSampleId, setSelectedSampleId] = useState<string>(PLAYGROUND_SAMPLES[2].id);
  const [running, setRunning] = useState(false);
  const [latencyMs, setLatencyMs] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScamAnalysisResponse | null>(null);

  const selectedSample =
    PLAYGROUND_SAMPLES.find((s) => s.id === selectedSampleId) || PLAYGROUND_SAMPLES[0];

  const handleRunSample = async (sample: PlaygroundSample) => {
    setSelectedSampleId(sample.id);
    setRunning(true);
    setError(null);
    setResult(null);
    setLatencyMs(null);

    const started = performance.now();
    try {
      const token = await getIdToken();
      let analysis: ScamAnalysisResponse;

      // Executes strictly against live backend APIs — NEVER writes to Firestore user vault
      if (sample.kind === 'message') {
        analysis = await scanMessageApi(token, {
          text: sample.payload.text || '',
          contextType: sample.payload.contextType || 'general',
          language,
          redactSensitive: settings.autoRedactSensitive,
        });
      } else if (sample.kind === 'url') {
        analysis = await scanUrlApi(token, {
          url: sample.payload.url || '',
          language,
          checkExternalReputation: settings.externalReputationEnabled,
        });
      } else if (sample.kind === 'email') {
        analysis = await scanEmailApi(token, {
          subject: sample.payload.subject || '',
          senderName: sample.payload.senderName || '',
          senderEmail: sample.payload.senderEmail || '',
          attachmentNames: sample.payload.attachmentNames || [],
          body: sample.payload.body || '',
          language,
          redactSensitive: settings.autoRedactSensitive,
        });
      } else {
        const pngFile = await createSyntheticPngSample(sample.payload.ocrBannerText || 'Synthetic OCR sample');
        analysis = await scanScreenshotApi(
          token,
          pngFile,
          language,
          settings.autoRedactSensitive
        );
      }

      setLatencyMs(Math.max(1, Math.round(performance.now() - started)));
      setResult(analysis);
    } catch (err) {
      setLatencyMs(Math.max(1, Math.round(performance.now() - started)));
      setError(err instanceof Error ? err.message : 'Playground backend scan failed.');
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <div className="inline-flex items-center gap-2 text-xs font-mono text-amber-300">
          <FlaskConical className="w-3.5 h-3.5" />
          TESTING ENVIRONMENT · NON-PRODUCTION DIAGNOSTICS · DEVELOPER RBAC
        </div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
          Developer Diagnostics & QA Console
        </h1>
        <p className="text-sm text-slate-400">
          Restricted developer environment for live health probes, ephemeral API testing (message, URL, email, OCR), ML confusion matrix analytics, security audit events, and Vitest reports.
        </p>
      </div>

      {/* Tab Navigation */}
      <div
        role="tablist"
        aria-label="Developer Console Sections"
        className="flex flex-wrap gap-2 border-b border-slate-800 pb-3"
      >
        {DEV_TABS.map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                active
                  ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
                  : 'bg-[#0B1222] text-slate-400 border border-slate-800 hover:text-slate-100'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {tab.label}
            </button>
          );
        })}
      </div>

      {activeTab === 'health' && <ApiHealthMonitor />}
      {activeTab === 'performance' && <PerformanceAnalyticsPanel />}
      {activeTab === 'audit' && <SecurityAuditLogPanel />}
      {activeTab === 'tests' && <TestCoverageDashboard />}

      {activeTab === 'playground' && (
        <section
          aria-label="Scan Test Playground"
          className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5"
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                Interactive Scan Test Playground
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Executes <code className="font-mono text-cyan-300">POST /api/scan/*</code> in ephemeral diagnostic mode (never saved to Firestore history).
              </p>
            </div>
            {latencyMs !== null && (
              <div className="inline-flex items-center gap-1.5 text-xs font-mono tabular-nums text-cyan-300 bg-[#070C18] border border-slate-800 rounded-lg px-3 py-1.5">
                <Clock className="w-3.5 h-3.5" />
                API Response: {latencyMs} ms
              </div>
            )}
          </div>

          {!user ? (
            <AuthGateCard
              language={language}
              title="Sign in with a Developer account to run live probes"
              description="Backend scan routes verify a Firebase Google ID token. Playground diagnostics never write test samples to your personal scan history."
            />
          ) : (
            <>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                {PLAYGROUND_SAMPLES.map((sample) => {
                  const selected = selectedSampleId === sample.id;
                  const isLegit = sample.classification === 'legitimate';
                  return (
                    <button
                      key={sample.id}
                      type="button"
                      onClick={() => {
                        setSelectedSampleId(sample.id);
                        setError(null);
                      }}
                      className={`text-left p-4 rounded-xl border transition-colors cursor-pointer space-y-2 ${
                        selected
                          ? 'bg-[#101A30] border-cyan-500/60'
                          : 'bg-[#070C18] border-slate-800 hover:border-slate-700'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-mono uppercase text-slate-400">
                          {sample.kind}
                        </span>
                        <span
                          className={`text-xs font-mono flex items-center gap-1 ${
                            isLegit ? 'text-emerald-400' : 'text-orange-400'
                          }`}
                        >
                          {isLegit ? (
                            <ShieldCheck className="w-3.5 h-3.5" />
                          ) : (
                            <AlertTriangle className="w-3.5 h-3.5" />
                          )}
                          {sample.classification.toUpperCase()}
                        </span>
                      </div>
                      <div className="text-sm font-semibold text-slate-100">{sample.label}</div>
                      <p className="text-xs text-slate-400 leading-relaxed">{sample.description}</p>
                    </button>
                  );
                })}
              </div>

              <div className="bg-[#070C18] border border-slate-800 rounded-lg p-4 space-y-3">
                <div className="flex items-center justify-between gap-3 flex-wrap">
                  <span className="text-xs font-semibold text-slate-200">
                    Selected Test Payload ({selectedSample.label})
                  </span>
                  <button
                    type="button"
                    disabled={running}
                    onClick={() => void handleRunSample(selectedSample)}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-semibold text-xs transition-colors cursor-pointer whitespace-nowrap shrink-0"
                  >
                    {running ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
                    {running ? 'Running Live Backend Scan...' : 'Execute Live Test Scan'}
                  </button>
                </div>
                <pre className="text-xs font-mono text-slate-300 whitespace-pre-wrap break-words bg-[#050914] border border-slate-800/80 rounded p-3">
                  {JSON.stringify(selectedSample.payload, null, 2)}
                </pre>
              </div>

              {error && (
                <div className="text-xs text-red-300 bg-red-950/30 border border-red-500/40 rounded-lg px-4 py-3">
                  <strong>Detection Error:</strong> {error}
                </div>
              )}

              {result && (
                <div className="space-y-5">
                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-4 bg-[#070C18] border border-slate-800 rounded-xl p-5">
                    <div>
                      <div className="text-xs text-slate-400">Risk Score</div>
                      <div className={`text-2xl font-bold font-mono tabular-nums mt-1 ${RISK_META[result.riskLevel].textColor}`}>
                        {result.riskScore} / 100
                      </div>
                    </div>
                    <div>
                      <div className="text-xs text-slate-400">Model Confidence</div>
                      <div className="text-2xl font-bold font-mono tabular-nums text-cyan-400 mt-1">
                        {Math.round(result.confidence * 100)}%
                      </div>
                    </div>
                    <div>
                      <div className="text-xs text-slate-400">Evidence Strength</div>
                      <div className="text-2xl font-bold capitalize text-slate-100 mt-1">
                        {result.evidenceStrength}
                      </div>
                    </div>
                    <div>
                      <div className="text-xs text-slate-400">Verified Indicators</div>
                      <div className="text-2xl font-bold font-mono tabular-nums text-slate-100 mt-1">
                        {result.indicators.length}
                      </div>
                    </div>
                  </div>

                  <DetectionEvidenceViewer result={result} />
                  <DetectionFeedbackPanel result={result} />
                </div>
              )}
            </>
          )}
        </section>
      )}
    </div>
  );
}

export const DeveloperDashboardPage = ScanPlaygroundPage;
