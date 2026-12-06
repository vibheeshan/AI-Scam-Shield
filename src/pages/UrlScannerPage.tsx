import { useState } from 'react';
import { Globe, Loader2, RotateCcw, ShieldAlert } from 'lucide-react';
import { AuthGateCard } from '../components/AuthGateCard';
import { ScanResultReport } from '../components/ScanResultReport';
import { useAuth } from '../hooks/useAuth';
import { URL_DEMO_PRESETS } from '../lib/samples';
import { scanUrlApi } from '../services/apiClient';
import {
  getRecommendationDocId,
  saveScanToFirestore,
  toggleRecommendationCompleted,
} from '../services/firestoreService';
import type { ScamAnalysisResponse, SupportedLanguage } from '../types/scam';
import { UI_COPY } from '../utils/i18n';

export function UrlScannerPage({
  language,
  onAskAssistant,
}: {
  language: SupportedLanguage;
  onAskAssistant: (summaryContext: string) => void;
}) {
  const { user, settings, getIdToken } = useAuth();
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScamAnalysisResponse | null>(null);
  const [savedScanId, setSavedScanId] = useState<string | null>(null);
  const copy = UI_COPY[language] || UI_COPY.en;

  if (!user) {
    return <AuthGateCard language={language} />;
  }

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim()) {
      setError('Please enter a website URL to inspect.');
      return;
    }

    setLoading(true);
    setError(null);
    setSavedScanId(null);

    try {
      const token = await getIdToken();
      const analysis = await scanUrlApi(token, {
        url,
        language,
        checkExternalReputation: settings.externalReputationEnabled,
      });
      setResult(analysis);
      const id = await saveScanToFirestore(user.uid, analysis);
      setSavedScanId(id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'URL inspection failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
          {copy.headers.urlTitle}
        </h1>
        <p className="text-sm text-slate-400 mt-1">
          {copy.headers.urlSubtitle}
        </p>
      </div>

      <div className="flex items-start gap-3 bg-[#070C18] border border-cyan-500/30 rounded-xl px-4 py-3 text-xs text-slate-300">
        <ShieldAlert className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
        <span>
          Submitted URLs are never rendered or opened in your browser. Inspection runs inside a restricted server-side sandbox with private IP blocking (SSRF protection) and a 4-hop redirect limit. External feed results are advisory and this is not official confirmation of site legitimacy or domain ownership.
        </span>
      </div>

      <form onSubmit={handleScan} className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <label htmlFor="url-input" className="text-xs font-medium text-slate-300">
            Target Website URL
          </label>
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs text-slate-500">Test presets:</span>
            {URL_DEMO_PRESETS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                onClick={() => {
                  setUrl(preset.url);
                  setError(null);
                }}
                className="px-2.5 py-1 rounded border border-slate-700 hover:border-cyan-500/50 text-xs text-slate-300 hover:text-cyan-300 transition-colors cursor-pointer"
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        <input
          id="url-input"
          type="text"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          maxLength={2048}
          placeholder="https://example.com/login"
          className="w-full bg-[#070C18] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded-lg px-4 py-3 text-sm font-mono text-slate-100 placeholder:text-slate-600"
        />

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
            {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Globe className="w-4 h-4" />}
            {loading ? copy.analyzing : 'Inspect URL Safely'}
          </button>
          {(url || result) && (
            <button
              type="button"
              onClick={() => {
                setUrl('');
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
