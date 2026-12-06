import { useState } from 'react';
import { Loader2, PhoneCall, ShieldCheck } from 'lucide-react';
import { AuthGateCard } from '../components/AuthGateCard';
import { ScanResultReport } from '../components/ScanResultReport';
import { useAuth } from '../hooks/useAuth';
import { scanTranscriptApi } from '../services/apiClient';
import {
  getRecommendationDocId,
  saveScanToFirestore,
  toggleRecommendationCompleted,
} from '../services/firestoreService';
import type { ScamAnalysisResponse, SupportedLanguage } from '../types/scam';
import { UI_COPY } from '../utils/i18n';

const TRANSCRIPT_PRESETS: Array<{ label: string; role: string; transcript: string }> = [
  {
    label: 'Fake Customs / Digital Arrest Call',
    role: 'Mumbai Customs / CBI Narcotics Desk',
    transcript:
      'Hello, I am Inspector Sharma from Mumbai Customs and CBI Narcotics Department. A parcel booked on your Aadhaar card contains illegal MDMA drugs and passports. You are now under Digital Arrest. Do not hang up or tell your family. Stay on this Skype video interrogation and transfer Rs 85,000 into the RBI verification escrow account immediately to avoid arrest warrant.',
  },
  {
    label: 'Call Forwarding & Courier Trick',
    role: 'BlueDart / FedEx Delivery Support',
    transcript:
      'Sir your parcel failed delivery. To cancel the order and avoid penalty, open your phone dialer and dial *401*9876543210# right now, or share the 6-digit OTP SMS that just arrived.',
  },
  {
    label: 'Legitimate Bank Card Alert Call',
    role: 'HDFC Automated Card Alert',
    transcript:
      'This is an automated security alert from HDFC Bank regarding an international transaction attempt of INR 4,200 on your credit card ending 4812. If you did not authorize this transaction, press 2 to block the card immediately. We will never ask for your OTP, PIN, or CVV.',
  },
];

export function TranscriptAnalyzerPage({
  language,
  onAskAssistant,
}: {
  language: SupportedLanguage;
  onAskAssistant: (summaryContext: string) => void;
}) {
  const { user, settings, getIdToken } = useAuth();
  const [callerClaimedRole, setCallerClaimedRole] = useState('');
  const [transcript, setTranscript] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScamAnalysisResponse | null>(null);
  const [savedScanId, setSavedScanId] = useState<string | null>(null);
  const copy = UI_COPY[language] || UI_COPY.en;

  if (!user) {
    return <AuthGateCard language={language} />;
  }

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (transcript.trim().length < 15) {
      setError('Please paste at least 15 characters of the phone call or voicemail transcript.');
      return;
    }

    setLoading(true);
    setError(null);
    setSavedScanId(null);

    try {
      const token = await getIdToken();
      const analysis = await scanTranscriptApi(token, {
        transcript: transcript.trim(),
        callerClaimedRole: callerClaimedRole.trim(),
        language,
        redactSensitive: settings.autoRedactSensitive,
      });
      setResult(analysis);
      const id = await saveScanToFirestore(user.uid, analysis);
      setSavedScanId(id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Transcript analysis failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
          {copy.headers.transcriptTitle}
        </h1>
        <p className="text-sm text-slate-400 mt-1">{copy.headers.transcriptSubtitle}</p>
      </div>

      <form
        onSubmit={handleAnalyze}
        className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5"
      >
        <div className="flex flex-wrap items-center gap-2">
          {TRANSCRIPT_PRESETS.map((preset) => (
            <button
              key={preset.label}
              type="button"
              onClick={() => {
                setCallerClaimedRole(preset.role);
                setTranscript(preset.transcript);
                setError(null);
              }}
              className="px-3 py-1.5 rounded-lg bg-[#070C18] border border-slate-700 hover:border-cyan-500/50 text-xs text-slate-200 transition-colors cursor-pointer"
            >
              {preset.label}
            </button>
          ))}
        </div>

        <div className="space-y-1.5">
          <label htmlFor="caller-role" className="block text-xs font-medium text-slate-300">
            Who did the caller claim to be? (optional)
          </label>
          <input
            id="caller-role"
            type="text"
            value={callerClaimedRole}
            onChange={(e) => setCallerClaimedRole(e.target.value)}
            maxLength={120}
            placeholder="e.g., CBI Officer, TRAI Telecom, Bank Fraud Desk, Courier Support"
            className="w-full bg-[#070C18] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded-lg px-4 py-2.5 text-sm text-slate-100 placeholder:text-slate-600"
          />
        </div>

        <div className="space-y-1.5">
          <label htmlFor="call-transcript" className="block text-xs font-medium text-slate-300">
            Call or Voicemail Transcript
          </label>
          <textarea
            id="call-transcript"
            rows={6}
            value={transcript}
            onChange={(e) => setTranscript(e.target.value)}
            maxLength={20000}
            placeholder="Paste what the caller said (or transcribe key demands such as Digital Arrest, *401* dialing, AnyDesk, or RBI escrow transfers)..."
            className="w-full bg-[#070C18] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded-lg p-4 text-sm text-slate-100 placeholder:text-slate-600"
          />
        </div>

        <div className="flex items-start gap-2.5 text-xs text-slate-400 bg-[#070C18] border border-slate-800/80 rounded-lg px-3.5 py-2.5">
          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          <span>
            Strict privacy notice: AI Scam Shield never accesses your microphone or records live phone calls here—only text you explicitly paste is analyzed.
          </span>
        </div>

        {error && (
          <div className="text-xs text-red-300 bg-red-950/30 border border-red-500/40 rounded-lg px-4 py-3">
            {error}
          </div>
        )}

        <button
          type="submit"
          disabled={loading}
          className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-semibold text-sm transition-colors cursor-pointer"
        >
          {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <PhoneCall className="w-4 h-4" />}
          {loading ? copy.analyzing : 'Analyze Call Transcript'}
        </button>
      </form>

      {result && (
        <ScanResultReport
          result={result}
          savedScanId={savedScanId}
          onAskAssistant={onAskAssistant}
          onToggleRecommendation={
            savedScanId
              ? (idx, nextCompleted) => {
                  void toggleRecommendationCompleted(
                    savedScanId,
                    getRecommendationDocId(idx),
                    nextCompleted
                  ).catch(() => {});
                }
              : undefined
          }
        />
      )}
    </div>
  );
}
