import { useState } from 'react';
import { Loader2, MessageSquareWarning, RotateCcw } from 'lucide-react';
import { AuthGateCard } from '../components/AuthGateCard';
import { ScanResultReport } from '../components/ScanResultReport';
import { useAuth } from '../hooks/useAuth';
import { scanMessageApi } from '../services/apiClient';
import { MESSAGE_DEMO_PRESETS } from '../lib/samples';
import {
  getRecommendationDocId,
  saveScanToFirestore,
  toggleRecommendationCompleted,
} from '../services/firestoreService';
import type { ScamAnalysisResponse, SupportedLanguage } from '../types/scam';
import { UI_COPY } from '../utils/i18n';

export function MessageScannerPage({
  language,
  onAskAssistant,
}: {
  language: SupportedLanguage;
  onAskAssistant: (summaryContext: string) => void;
}) {
  const { user, settings, getIdToken } = useAuth();
  const [text, setText] = useState('');
  const [contextType, setContextType] = useState<'sms' | 'whatsapp' | 'job_offer' | 'shopping' | 'payment' | 'general'>('sms');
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
    if (text.trim().length < 5) {
      setError('Please enter at least 5 characters to analyze.');
      return;
    }

    setLoading(true);
    setError(null);
    setSavedScanId(null);

    try {
      const token = await getIdToken();
      const analysis = await scanMessageApi(token, {
        text,
        contextType,
        language,
        redactSensitive: settings.autoRedactSensitive,
      });
      setResult(analysis);
      const id = await saveScanToFirestore(user.uid, analysis);
      setSavedScanId(id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Message analysis failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
          {copy.headers.messageTitle}
        </h1>
        <p className="text-sm text-slate-400 mt-1">
          {copy.headers.messageSubtitle}
        </p>
      </div>

      <form onSubmit={handleAnalyze} className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-1.5 p-1 bg-[#070C18] border border-slate-800 rounded-lg">
            {(
              [
                ['sms', 'SMS'],
                ['whatsapp', 'WhatsApp'],
                ['job_offer', 'Job / Intern'],
                ['payment', 'Payment / UPI'],
                ['shopping', 'Shopping'],
                ['general', 'General'],
              ] as const
            ).map(([val, label]) => (
              <button
                key={val}
                type="button"
                onClick={() => setContextType(val)}
                className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                  contextType === val
                    ? 'bg-cyan-500 text-slate-950 font-semibold'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs text-slate-500">Test presets:</span>
            {MESSAGE_DEMO_PRESETS.map((sample) => (
              <button
                key={sample.id}
                type="button"
                onClick={() => {
                  setText(sample.text);
                  setContextType(sample.contextType);
                  setError(null);
                }}
                className="px-2.5 py-1 rounded border border-slate-700 hover:border-cyan-500/50 text-xs text-slate-300 hover:text-cyan-300 transition-colors cursor-pointer"
              >
                {sample.label}
              </button>
            ))}
          </div>
        </div>

        <div className="space-y-2">
          <label htmlFor="message-input" className="block text-xs font-medium text-slate-300">
            Suspicious Message Content
          </label>
          <textarea
            id="message-input"
            rows={5}
            value={text}
            onChange={(e) => setText(e.target.value)}
            maxLength={12000}
            placeholder="Paste the SMS, WhatsApp message, job offer, or payment request here..."
            className="w-full bg-[#070C18] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded-lg p-4 text-sm text-slate-100 placeholder:text-slate-600 resize-y"
          />
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>
              {settings.autoRedactSensitive
                ? 'Sensitive numbers/OTPs will be redacted before saving to history.'
                : 'Auto-redaction is disabled in Settings.'}
            </span>
            <span className="font-mono tabular-nums">{text.length} / 12000</span>
          </div>
        </div>

        {error && (
          <div className="text-xs text-red-300 bg-red-950/30 border border-red-500/40 rounded-lg px-4 py-3">
            {error}
          </div>
        )}

        <div className="flex items-center gap-3">
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-semibold text-sm transition-colors cursor-pointer"
          >
            {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <MessageSquareWarning className="w-4 h-4" />}
            {loading ? copy.analyzing : copy.analyzeNow}
          </button>
          {(text || result) && (
            <button
              type="button"
              onClick={() => {
                setText('');
                setResult(null);
                setError(null);
                setSavedScanId(null);
              }}
              className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-lg border border-slate-700 hover:border-slate-600 text-slate-300 text-sm transition-colors cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Reset
            </button>
          )}
        </div>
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
