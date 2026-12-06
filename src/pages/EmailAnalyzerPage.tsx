import { useState } from 'react';
import { Loader2, Mail, RotateCcw } from 'lucide-react';
import { AuthGateCard } from '../components/AuthGateCard';
import { ScanResultReport } from '../components/ScanResultReport';
import { useAuth } from '../hooks/useAuth';
import { EMAIL_DEMO_PRESETS } from '../lib/samples';
import { scanEmailApi } from '../services/apiClient';
import {
  getRecommendationDocId,
  saveScanToFirestore,
  toggleRecommendationCompleted,
} from '../services/firestoreService';
import type { ScamAnalysisResponse, SupportedLanguage } from '../types/scam';
import { UI_COPY } from '../utils/i18n';

export function EmailAnalyzerPage({
  language,
  onAskAssistant,
}: {
  language: SupportedLanguage;
  onAskAssistant: (summaryContext: string) => void;
}) {
  const { user, settings, getIdToken } = useAuth();
  const [senderName, setSenderName] = useState('');
  const [senderEmail, setSenderEmail] = useState('');
  const [subject, setSubject] = useState('');
  const [attachmentsRaw, setAttachmentsRaw] = useState('');
  const [body, setBody] = useState('');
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
    if (body.trim().length < 10) {
      setError('Please enter at least 10 characters of email body content.');
      return;
    }

    const attachmentNames = attachmentsRaw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 20);

    setLoading(true);
    setError(null);
    setSavedScanId(null);

    try {
      const token = await getIdToken();
      const analysis = await scanEmailApi(token, {
        subject,
        senderEmail,
        senderName,
        body,
        attachmentNames,
        language,
        redactSensitive: settings.autoRedactSensitive,
      });
      setResult(analysis);
      const id = await saveScanToFirestore(user.uid, analysis);
      setSavedScanId(id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Email analysis failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
          {copy.headers.emailTitle}
        </h1>
        <p className="text-sm text-slate-400 mt-1">
          {copy.headers.emailSubtitle}
        </p>
      </div>

      <form onSubmit={handleAnalyze} className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <span className="text-xs font-medium text-slate-300">Email Header & Body Details</span>
          <div className="flex flex-wrap items-center gap-2">
            {EMAIL_DEMO_PRESETS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                onClick={() => {
                  setSenderName(preset.senderName);
                  setSenderEmail(preset.senderEmail);
                  setSubject(preset.subject);
                  setAttachmentsRaw(preset.attachments);
                  setBody(preset.body);
                  setError(null);
                }}
                className="px-3 py-1 rounded border border-slate-700 hover:border-cyan-500/50 text-xs text-slate-300 hover:text-cyan-300 transition-colors cursor-pointer"
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div className="space-y-1.5">
            <label htmlFor="email-sender-name" className="block text-xs text-slate-400">
              Sender Display Name (Optional)
            </label>
            <input
              id="email-sender-name"
              type="text"
              value={senderName}
              onChange={(e) => setSenderName(e.target.value)}
              placeholder="e.g. PayPal Security Team"
              className="w-full bg-[#070C18] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded-lg px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-600"
            />
          </div>
          <div className="space-y-1.5">
            <label htmlFor="email-sender-address" className="block text-xs text-slate-400">
              Sender Email Address (Optional)
            </label>
            <input
              id="email-sender-address"
              type="text"
              value={senderEmail}
              onChange={(e) => setSenderEmail(e.target.value)}
              placeholder="e.g. support.verify@gmail.com"
              className="w-full bg-[#070C18] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded-lg px-3.5 py-2.5 text-sm font-mono text-slate-100 placeholder:text-slate-600"
            />
          </div>
          <div className="space-y-1.5">
            <label htmlFor="email-subject" className="block text-xs text-slate-400">
              Subject Line (Optional)
            </label>
            <input
              id="email-subject"
              type="text"
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              placeholder="e.g. Urgent: Verify your account"
              className="w-full bg-[#070C18] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded-lg px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-600"
            />
          </div>
          <div className="space-y-1.5">
            <label htmlFor="email-attachments" className="block text-xs text-slate-400">
              Attachment Filenames (Comma-separated, never executed)
            </label>
            <input
              id="email-attachments"
              type="text"
              value={attachmentsRaw}
              onChange={(e) => setAttachmentsRaw(e.target.value)}
              placeholder="e.g. invoice.html.zip, update.apk"
              className="w-full bg-[#070C18] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded-lg px-3.5 py-2.5 text-sm font-mono text-slate-100 placeholder:text-slate-600"
            />
          </div>
        </div>

        <div className="space-y-1.5">
          <label htmlFor="email-body" className="block text-xs text-slate-400">
            Email Body Content
          </label>
          <textarea
            id="email-body"
            rows={6}
            value={body}
            onChange={(e) => setBody(e.target.value)}
            maxLength={20000}
            placeholder="Paste the suspicious email text here..."
            className="w-full bg-[#070C18] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded-lg p-4 text-sm text-slate-100 placeholder:text-slate-600 resize-y"
          />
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
            {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Mail className="w-4 h-4" />}
            {loading ? copy.analyzing : 'Analyze Email'}
          </button>
          {(body || subject || result) && (
            <button
              type="button"
              onClick={() => {
                setSenderName('');
                setSenderEmail('');
                setSubject('');
                setAttachmentsRaw('');
                setBody('');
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
