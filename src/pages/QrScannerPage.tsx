import QRCode from 'qrcode';
import { useEffect, useRef, useState } from 'react';
import { Loader2, QrCode, ShieldCheck, Trash2, Upload } from 'lucide-react';
import { AuthGateCard } from '../components/AuthGateCard';
import { ScanResultReport } from '../components/ScanResultReport';
import { useAuth } from '../hooks/useAuth';
import { scanQrApi } from '../services/apiClient';
import {
  getRecommendationDocId,
  saveScanToFirestore,
  toggleRecommendationCompleted,
} from '../services/firestoreService';
import type { ScamAnalysisResponse, SupportedLanguage } from '../types/scam';
import { UI_COPY } from '../utils/i18n';

const MAX_BYTES = 5 * 1024 * 1024;
const ALLOWED_TYPES = ['image/png', 'image/jpeg', 'image/jpg'];

const SAMPLE_QR_PRESETS: Array<{ label: string; fileName: string; payload: string }> = [
  {
    label: 'Load Fake UPI Refund QR Sample',
    fileName: 'upi-refund-trap-qr.png',
    payload: 'upi://pay?pa=claim-refund99@okicici&pn=Prize%20Refund%20Desk&am=4999&tn=Claim%20Cashback%20Refund',
  },
  {
    label: 'Load Phishing Link QR Sample',
    fileName: 'phishing-kyc-qr.png',
    payload: 'http://sbi-kyc-update.xyz/verify/pan',
  },
  {
    label: 'Load Safe Official QR Sample',
    fileName: 'safe-npci-qr.png',
    payload: 'https://www.npci.org.in/',
  },
];

async function createSampleQrPngFile(payload: string, fileName: string): Promise<File> {
  const dataUrl = await QRCode.toDataURL(payload, { width: 280, margin: 2 });
  const base64 = dataUrl.split(',')[1] || '';
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new File([bytes], fileName, { type: 'image/png' });
}

export function QrScannerPage({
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
      if (previewUrl) URL.revokeObjectURL(previewUrl);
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
      setError('Only PNG, JPG, and JPEG QR code images are supported.');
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

  const handleLoadSample = async (preset: (typeof SAMPLE_QR_PRESETS)[number]) => {
    setError(null);
    setResult(null);
    setSavedScanId(null);
    try {
      const sampleFile = await createSampleQrPngFile(preset.payload, preset.fileName);
      handleFileSelected(sampleFile);
    } catch {
      setError('Unable to synthesize sample QR image in this browser environment.');
    }
  };

  const handleAnalyze = async () => {
    if (!file) {
      setError('Please upload or load a QR code PNG/JPEG image to decode and inspect.');
      return;
    }

    setLoading(true);
    setError(null);
    setSavedScanId(null);

    try {
      const token = await getIdToken();
      const analysis = await scanQrApi(token, file, language, settings.autoRedactSensitive);
      setResult(analysis);
      const id = await saveScanToFirestore(user.uid, analysis);
      setSavedScanId(id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'QR code security analysis failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
          {copy.headers.qrTitle}
        </h1>
        <p className="text-sm text-slate-400 mt-1">{copy.headers.qrSubtitle}</p>
      </div>

      <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-center gap-2">
          {SAMPLE_QR_PRESETS.map((preset) => (
            <button
              key={preset.fileName}
              type="button"
              onClick={() => void handleLoadSample(preset)}
              className="px-3 py-1.5 rounded-lg bg-[#070C18] border border-slate-700 hover:border-cyan-500/50 text-xs text-slate-200 transition-colors cursor-pointer"
            >
              {preset.label}
            </button>
          ))}
        </div>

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
                Click to upload a QR code image
              </div>
              <div className="text-xs text-slate-400">
                PNG, JPG, or JPEG · Maximum 5 MB · Offline pixel decode (destination is never opened)
              </div>
            </div>
          </button>
        ) : (
          <div className="flex flex-col sm:flex-row gap-6 items-start">
            {previewUrl && (
              <img
                src={previewUrl}
                alt="Uploaded QR preview"
                className="w-full sm:w-48 max-h-56 object-contain rounded-lg border border-slate-800 bg-white p-2"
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
                  {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <QrCode className="w-4 h-4" />}
                  {loading ? copy.analyzing : 'Decode & Inspect QR'}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    if (previewUrl) URL.revokeObjectURL(previewUrl);
                    setFile(null);
                    setPreviewUrl(null);
                    setResult(null);
                    setSavedScanId(null);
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

        <div className="flex items-start gap-2.5 text-xs text-slate-400 bg-[#070C18] border border-slate-800/80 rounded-lg px-3.5 py-2.5">
          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          <span>
            Offline pixel decode + SSRF-hardened inspection: AI Scam Shield never follows payment URIs or opens decoded QR links in a browser.
          </span>
        </div>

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
