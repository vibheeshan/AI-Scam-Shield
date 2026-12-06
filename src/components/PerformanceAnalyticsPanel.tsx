import { useEffect, useState } from 'react';
import { BarChart3, Loader2, RefreshCw } from 'lucide-react';
import type { EvaluationMetrics } from '../../ml/evaluation/evaluate';
import { fetchMlEvaluationApi } from '../services/apiClient';

export function PerformanceAnalyticsPanel() {
  const [metrics, setMetrics] = useState<EvaluationMetrics | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadMetrics = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchMlEvaluationApi();
      setMetrics(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load ML evaluation metrics.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadMetrics();
  }, []);

  return (
    <section
      aria-label="Model Performance Analytics"
      className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5"
    >
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 text-base font-semibold text-slate-100">
            <BarChart3 className="w-4 h-4 text-cyan-400" />
            Model Performance Analytics (ML Evaluation)
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Live held-out split metrics calculated directly from <code className="font-mono text-cyan-300">/api/ml-evaluation</code> without synthetic inflation.
          </p>
        </div>
        <button
          type="button"
          disabled={loading}
          onClick={() => void loadMetrics()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 hover:border-cyan-500/50 text-xs text-slate-200 transition-colors cursor-pointer whitespace-nowrap shrink-0 self-start"
        >
          {loading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RefreshCw className="w-3.5 h-3.5" />}
          Re-evaluate Classifier
        </button>
      </div>

      {error ? (
        <div className="text-xs text-red-300 bg-red-950/30 border border-red-500/40 rounded-lg px-4 py-3">
          {error}
        </div>
      ) : loading && !metrics ? (
        <div className="h-32 bg-slate-800/40 rounded-lg animate-pulse" />
      ) : metrics ? (
        <div className="space-y-5">
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
            <div className="bg-[#070C18] border border-slate-800 rounded-lg p-3.5">
              <div className="text-xs text-slate-400">Accuracy</div>
              <div className="text-xl font-bold font-mono tabular-nums text-cyan-400 mt-1">
                {(metrics.accuracy * 100).toFixed(1)}%
              </div>
            </div>
            <div className="bg-[#070C18] border border-slate-800 rounded-lg p-3.5">
              <div className="text-xs text-slate-400">Precision</div>
              <div className="text-xl font-bold font-mono tabular-nums text-emerald-400 mt-1">
                {(metrics.precision * 100).toFixed(1)}%
              </div>
            </div>
            <div className="bg-[#070C18] border border-slate-800 rounded-lg p-3.5">
              <div className="text-xs text-slate-400">Recall</div>
              <div className="text-xl font-bold font-mono tabular-nums text-emerald-400 mt-1">
                {(metrics.recall * 100).toFixed(1)}%
              </div>
            </div>
            <div className="bg-[#070C18] border border-slate-800 rounded-lg p-3.5">
              <div className="text-xs text-slate-400">F1 Score</div>
              <div className="text-xl font-bold font-mono tabular-nums text-slate-100 mt-1">
                {(metrics.f1Score * 100).toFixed(1)}%
              </div>
            </div>
            <div className="bg-[#070C18] border border-slate-800 rounded-lg p-3.5">
              <div className="text-xs text-slate-400">False Positive Rate</div>
              <div className="text-xl font-bold font-mono tabular-nums text-amber-400 mt-1">
                {(metrics.falsePositiveRate * 100).toFixed(1)}%
              </div>
            </div>
            <div className="bg-[#070C18] border border-slate-800 rounded-lg p-3.5">
              <div className="text-xs text-slate-400">False Negative Rate</div>
              <div className="text-xl font-bold font-mono tabular-nums text-orange-400 mt-1">
                {(metrics.falseNegativeRate * 100).toFixed(1)}%
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-[#070C18] border border-slate-800 rounded-lg p-4 space-y-3">
              <div className="text-xs font-semibold text-slate-200">
                Held-Out Confusion Matrix ({metrics.testSamples} test / {metrics.trainSamples} train)
              </div>
              <div className="grid grid-cols-2 gap-2.5 text-xs font-mono tabular-nums">
                <div className="bg-emerald-950/25 border border-emerald-500/30 rounded-lg p-3">
                  <div className="text-slate-400">True Positives (TP)</div>
                  <div className="text-lg font-bold text-emerald-300 mt-0.5">
                    {metrics.confusionMatrix.truePositives}
                  </div>
                </div>
                <div className="bg-amber-950/25 border border-amber-500/30 rounded-lg p-3">
                  <div className="text-slate-400">False Positives (FP)</div>
                  <div className="text-lg font-bold text-amber-300 mt-0.5">
                    {metrics.confusionMatrix.falsePositives}
                  </div>
                </div>
                <div className="bg-orange-950/25 border border-orange-500/30 rounded-lg p-3">
                  <div className="text-slate-400">False Negatives (FN)</div>
                  <div className="text-lg font-bold text-orange-300 mt-0.5">
                    {metrics.confusionMatrix.falseNegatives}
                  </div>
                </div>
                <div className="bg-cyan-950/25 border border-cyan-500/30 rounded-lg p-3">
                  <div className="text-slate-400">True Negatives (TN)</div>
                  <div className="text-lg font-bold text-cyan-300 mt-0.5">
                    {metrics.confusionMatrix.trueNegatives}
                  </div>
                </div>
              </div>
            </div>

            <div className="bg-[#070C18] border border-slate-800 rounded-lg p-4 space-y-3">
              <div className="text-xs font-semibold text-slate-200">
                Per-Language Held-Out Breakdown ({metrics.totalSamples} total samples)
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono tabular-nums">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-1.5 pr-3 font-medium">Lang</th>
                      <th className="py-1.5 px-2 text-right font-medium">Total</th>
                      <th className="py-1.5 px-2 text-right font-medium">Test</th>
                      <th className="py-1.5 px-2 text-right font-medium">Acc</th>
                      <th className="py-1.5 pl-2 text-right font-medium">F1</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 text-slate-200">
                    {metrics.supportedLanguages.map((lang) => {
                      const row = metrics.byLanguage[lang];
                      return (
                        <tr key={lang}>
                          <td className="py-2 pr-3 uppercase font-semibold">{lang}</td>
                          <td className="py-2 px-2 text-right">{row.totalSamples}</td>
                          <td className="py-2 px-2 text-right">{row.testSamples}</td>
                          <td className="py-2 px-2 text-right text-cyan-300">
                            {(row.accuracy * 100).toFixed(1)}%
                          </td>
                          <td className="py-2 pl-2 text-right text-emerald-300">
                            {(row.f1Score * 100).toFixed(1)}%
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          <div className="text-xs text-slate-400 font-mono">
            Model: {metrics.modelName} · Split: {metrics.splitMethod} · Vocab: {metrics.vocabularySize} tokens
          </div>
        </div>
      ) : null}
    </section>
  );
}
