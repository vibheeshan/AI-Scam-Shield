import { useRef, useState } from 'react';
import { FileText, Loader2, ShieldAlert, Trash2, Upload } from 'lucide-react';
import { AuthGateCard } from '../components/AuthGateCard';
import { ScanResultReport } from '../components/ScanResultReport';
import { useAuth } from '../hooks/useAuth';
import { scanDocumentApi } from '../services/apiClient';
import {
  getRecommendationDocId,
  saveScanToFirestore,
  toggleRecommendationCompleted,
} from '../services/firestoreService';
import type { ScamAnalysisResponse, SupportedLanguage } from '../types/scam';
import { UI_COPY } from '../utils/i18n';

const MAX_BYTES = 5 * 1024 * 1024;
const ALLOWED_TYPES = ['application/pdf', 'image/png', 'image/jpeg', 'image/jpg', 'text/plain', 'text/csv'];
const ALLOWED_EXTENSIONS = /\.(pdf|png|jpe?g|txt|csv)$/i;

const SAMPLE_DOCUMENTS: Array<{ label: string; fileName: string; content: string }> = [
  {
    label: 'Load Suspicious Renewal Invoice Sample',
    fileName: 'fake-norton-renewal-invoice.txt',
    content: [
      'INVOICE #NR-88412 — URGENT AUTO-DEBIT NOTICE',
      'Vendor: Norton Security Renewal Billing Dept (Microsoft / Geek Squad Partner)',
      'Amount Due: $499.00 — Will be auto-debited unless you call immediately to cancel.',
      'Alternative Quick Settlement UPI: billing-desk91@okicici or Google Play Gift Card.',
      'Reply Billing Email: renewal.claims.desk@gmail.com',
      'Cancel link: http://norton-refund-help.xyz/cancel',
    ].join('\n'),
  },
  {
    label: 'Load Legitimate Tax Invoice Sample',
    fileName: 'legit-office-supply-invoice.txt',
    content: [
      'TAX INVOICE #INV-2026-104',
      'Issuer: Kaveri Stationery & Office Supplies Pvt Ltd (GSTIN: 29ABCDE1234F1Z5)',
      'Billing Address: 42 MG Road, Bengaluru 560001',
      'Subtotal: INR 1,800 | CGST 9%: INR 162 | SGST 9%: INR 162 | Total: INR 2,124',
      'Payment Terms: Net 15 days via NEFT to corporate account or billing@kaverisupplies.co.in.',
    ].join('\n'),
  },
];

export function DocumentAnalyzerPage({
  language,
  onAskAssistant,
}: {
  language: SupportedLanguage;
  onAskAssistant: (summaryContext: string) => void;
}) {
  const { user, settings, getIdToken } = useAuth();
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScamAnalysisResponse | null>(null);
  const [savedScanId, setSavedScanId] = useState<string | null>(null);
  const copy = UI_COPY[language] || UI_COPY.en;

  if (!user) {
    return <AuthGateCard language={language} />;
  }

  const handleFileSelected = (selected: File | null) => {
    setError(null);
    setResult(null);
    setSavedScanId(null);

    if (!selected) return;
    const validType =
      ALLOWED_TYPES.includes(selected.type) ||
      (!selected.type && ALLOWED_EXTENSIONS.test(selected.name));

    if (!validType) {
      setError('Only PDF, PNG, JPEG, TXT, and CSV documents are supported.');
      return;
    }
    if (selected.size > MAX_BYTES) {
      setError('File size exceeds the 5 MB limit.');
      return;
    }

    setFile(selected);
  };

  const handleLoadSample = (sample: (typeof SAMPLE_DOCUMENTS)[number]) => {
    const sampleFile = new File([sample.content], sample.fileName, { type: 'text/plain' });
    handleFileSelected(sampleFile);
  };

  const handleAnalyze = async () => {
    if (!file) {
      setError('Please upload or load a PDF, image, or text invoice/document to analyze.');
      return;
    }

    setLoading(true);
    setError(null);
    setSavedScanId(null);

    try {
      const token = await getIdToken();
      const analysis = await scanDocumentApi(token, file, language, settings.autoRedactSensitive);
      setResult(analysis);
      const id = await saveScanToFirestore(user.uid, analysis);
      setSavedScanId(id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Document forensics analysis failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
          {copy.headers.documentTitle}
        </h1>
        <p className="text-sm text-slate-400 mt-1">{copy.headers.documentSubtitle}</p>
      </div>

      <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-center gap-2">
          {SAMPLE_DOCUMENTS.map((sample) => (
            <button
              key={sample.fileName}
              type="button"
              onClick={() => handleLoadSample(sample)}
              className="px-3 py-1.5 rounded-lg bg-[#070C18] border border-slate-700 hover:border-cyan-500/50 text-xs text-slate-200 transition-colors cursor-pointer"
            >
              {sample.label}
            </button>
          ))}
        </div>

        <input
          ref={inputRef}
          type="file"
          accept=".pdf,.png,.jpg,.jpeg,.txt,.csv,application/pdf,image/png,image/jpeg,text/plain,text/csv"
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
                Click to upload invoice, receipt, or notice document
              </div>
              <div className="text-xs text-slate-400">
                PDF, PNG, JPEG, TXT, CSV · Maximum 5 MB · Magic-byte verified & never executed
              </div>
            </div>
          </button>
        ) : (
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-[#070C18] border border-slate-800 rounded-xl p-4">
            <div className="flex items-center gap-3 min-w-0">
              <FileText className="w-8 h-8 text-cyan-400 shrink-0" />
              <div className="min-w-0">
                <div className="text-sm font-semibold text-slate-100 truncate">{file.name}</div>
                <div className="text-xs text-slate-400 font-mono mt-0.5">
                  {file.type || 'text/plain'} · {(file.size / 1024).toFixed(1)} KB
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3 shrink-0">
              <button
                type="button"
                disabled={loading}
                onClick={() => void handleAnalyze()}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-semibold text-sm transition-colors cursor-pointer"
              >
                {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <FileText className="w-4 h-4" />}
                {loading ? copy.analyzing : 'Analyze Document Forensics'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setFile(null);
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
        )}

        <div className="flex items-start gap-2.5 text-xs text-slate-400 bg-[#070C18] border border-slate-800/80 rounded-lg px-3.5 py-2.5">
          <ShieldAlert className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
          <span>
            Uploaded PDFs, images, and text files are inspected purely as raw bytes/text for invoice & impersonation anomalies—scripts or macros are never executed.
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
