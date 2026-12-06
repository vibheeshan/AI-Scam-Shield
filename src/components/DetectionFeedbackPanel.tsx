import { useState } from 'react';
import { CheckCircle2, Flag, Loader2 } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { submitDetectionFeedbackApi } from '../services/apiClient';
import type { FeedbackVerdict, ScamAnalysisResponse } from '../types/scam';

export function DetectionFeedbackPanel({ result }: { result: ScamAnalysisResponse }) {
  const { user, getIdToken } = useAuth();
  const [open, setOpen] = useState(false);
  const [verdict, setVerdict] = useState<FeedbackVerdict>('false_positive');
  const [notes, setNotes] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [submittedId, setSubmittedId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!user) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (notes.trim().length < 5) {
      setError('Please enter at least 5 characters describing the issue.');
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const token = await getIdToken();
      const res = await submitDetectionFeedbackApi(token, {
        scanHash: result.sanitizedHash,
        inputType: result.inputType,
        reportedRiskLevel: result.riskLevel,
        expectedVerdict: verdict,
        notes,
        samplePreview: result.sanitizedPreview.slice(0, 200),
      });
      setSubmittedId(res.feedback.id);
      setNotes('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to submit detection feedback.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-5 space-y-3">
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div className="flex items-center gap-2 text-xs text-slate-300">
          <Flag className="w-4 h-4 text-cyan-400" />
          <span>Did the risk engine misclassify this content? Submit feedback for evaluation.</span>
        </div>
        {!open && !submittedId && (
          <button
            type="button"
            onClick={() => setOpen(true)}
            className="px-3 py-1.5 rounded-lg border border-slate-700 hover:border-cyan-500/50 text-xs font-medium text-slate-200 transition-colors cursor-pointer"
          >
            Report Incorrect Verdict
          </button>
        )}
      </div>

      {submittedId && (
        <div className="text-xs text-emerald-300 bg-emerald-950/30 border border-emerald-500/30 rounded-lg px-3.5 py-2.5 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>Feedback recorded for offline evaluation ({submittedId}).</span>
        </div>
      )}

      {open && !submittedId && (
        <form onSubmit={handleSubmit} className="space-y-3 border-t border-slate-800/80 pt-3">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="feedback-verdict" className="block text-xs text-slate-400">
                Issue Type
              </label>
              <select
                id="feedback-verdict"
                value={verdict}
                onChange={(e) => setVerdict(e.target.value as FeedbackVerdict)}
                className="w-full bg-[#070C18] border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100"
              >
                <option value="false_positive">False Positive (Legitimate flagged as risky)</option>
                <option value="false_negative">False Negative (Scam scored too low)</option>
                <option value="category_mismatch">Wrong Scam Category / Explanation</option>
              </select>
            </div>
            <div className="space-y-1">
              <label htmlFor="feedback-notes" className="block text-xs text-slate-400">
                Explanation (sensitive tokens auto-redacted)
              </label>
              <input
                id="feedback-notes"
                type="text"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                maxLength={500}
                placeholder="Briefly describe what looks wrong..."
                className="w-full bg-[#070C18] border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 placeholder:text-slate-600"
              />
            </div>
          </div>

          {error && (
            <div className="text-xs text-red-300 bg-red-950/30 border border-red-500/40 rounded-lg px-3 py-2">
              {error}
            </div>
          )}

          <div className="flex items-center gap-2">
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 text-xs font-semibold cursor-pointer"
            >
              {submitting && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              Submit Feedback
            </button>
            <button
              type="button"
              onClick={() => setOpen(false)}
              className="px-3 py-1.5 rounded-lg border border-slate-700 text-xs text-slate-300 cursor-pointer"
            >
              Cancel
            </button>
          </div>
        </form>
      )}
    </div>
  );
}
