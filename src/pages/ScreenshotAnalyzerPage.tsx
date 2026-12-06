import { useEffect, useRef, useState } from 'react';
import { Image as ImageIcon, Loader2, Trash2, Upload } from 'lucide-react';
import { AuthGateCard } from '../components/AuthGateCard';
import { ScanResultReport } from '../components/ScanResultReport';
import { useAuth } from '../hooks/useAuth';
import { scanScreenshotApi } from '../services/apiClient';
import {
  getRecommendationDocId,
  saveScanToFirestore,
  toggleRecommendationCompleted,
} from '../services/firestoreService';
import type { ScamAnalysisResponse, SupportedLanguage } from '../types/scam';
import { UI_COPY } from '../utils/i18n';

const MAX_BYTES = 5 * 1024 * 1024;
const ALLOWED_TYPES = ['image/png', 'image/jpeg', 'image/jpg'];

export function ScreenshotAnalyzerPage({
  language,
  onAskAssistant,
}: {
  language: SupportedLanguage;
  onAskAssistant: (summaryContext: string) => void;
}) {
  const { user, settings, getIdToken } = useAuth();
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScamAnalysisResponse | null>(null);
  const [savedScanId, setSavedScanId] = useState<string | null>(null);
  const copy = UI_COPY[language] || UI_COPY.en;

  useEffect(() => {
    return () => {
      if (previewUrl) {
        URL.revokeObjectURL(previewUrl);
      }
    };
  }, [previewUrl]);

  if (!user) {
    return <AuthGateCard language={language} />;
  }

  const handleFileSelected = (selected: File | null) => {
    setError(null);
    setResult(null);
    setSavedScanId(null);

    if (!selected) return;
    if (!ALLOWED_TYPES.includes(selected.type)) {
      setError('Only PNG, JPG, and JPEG screenshots are supported.');
      return;
    }
    if (selected.size > MAX_BYTES) {
      setError('File size exceeds the 5 MB limit.');
      return;
    }

    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setFile(selected);
    setPreviewUrl(URL.createObjectURL(selected));
  };

  const handleAnalyze = async () => {
    if (!file) {
      setError('Please select a screenshot to extract and analyze.');
      return;
    }

    setLoading(true);
    setError(null);
    setSavedScanId(null);

    try {
      const token = await getIdToken();
      const analysis = await scanScreenshotApi(token, file, language, settings.autoRedactSensitive);
      setResult(analysis);
      const id = await saveScanToFirestore(user.uid, analysis);
      setSavedScanId(id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Screenshot OCR analysis failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
          {copy.headers.screenshotTitle}
        </h1>
        <p className="text-sm text-slate-400 mt-1">
          {copy.headers.screenshotSubtitle}
        </p>
      </div>

      <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5">
        <input
          ref={inputRef}
          type="file"
          accept=".png,.jpg,.jpeg,image/png,image/jpeg"
          onChange={(e) => handleFileSelected(e.target.files?.[0] || null)}
          className="hidden"
        />

        {!file ? (
          <button
            type="button"
            onClick={() => inputRef.current?.click()}
            className="w-full border-2 border-dashed border-slate-700 hover:border-cyan-500/60 bg-[#070C18] rounded-xl p-10 flex flex-col items-center justify-center gap-3 text-center transition-colors cursor-pointer"
          >
            <Upload className="w-8 h-8 text-cyan-400" />
            <div className="space-y-1">
              <div className="text-sm font-semibold text-slate-200">
                Click to upload suspicious screenshot
              </div>
              <div className="text-xs text-slate-400">
                PNG, JPG, or JPEG · Maximum 5 MB · Magic-byte verified on server
              </div>
            </div>
          </button>
        ) : (
          <div className="flex flex-col sm:flex-row gap-6 items-start">
            {previewUrl && (
              <img
                src={previewUrl}
                alt="Uploaded screenshot preview"
                className="w-full sm:w-56 max-h-64 object-contain rounded-lg border border-slate-800 bg-[#070C18]"
              />
            )}
            <div className="flex-1 space-y-4">
              <div>
                <div className="text-sm font-semibold text-slate-100">{file.name}</div>
                <div className="text-xs text-slate-400 font-mono mt-0.5">
                  {file.type} · {(file.size / 1024).toFixed(1)} KB
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => void handleAnalyze()}
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-semibold text-sm transition-colors cursor-pointer"
                >
                  {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <ImageIcon className="w-4 h-4" />}
                  {loading ? copy.analyzing : 'Extract Text & Analyze'}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    if (previewUrl) URL.revokeObjectURL(previewUrl);
                    setFile(null);
                    setPreviewUrl(null);
                    setResult(null);
                    setError(null);
                  }}
                  className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-lg border border-slate-700 hover:border-red-500/40 text-slate-300 hover:text-red-300 text-sm transition-colors cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  Remove
                </button>
              </div>
            </div>
          </div>
        )}

        {error && (
          <div className="text-xs text-red-300 bg-red-950/30 border border-red-500/40 rounded-lg px-4 py-3">
            {error}
          </div>
        )}
      </div>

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
