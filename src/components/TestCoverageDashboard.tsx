import { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, FileCheck2, Loader2, RefreshCw, XCircle } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { fetchTestDiagnosticsApi } from '../services/apiClient';
import type { TestCoverageDashboardResponse } from '../types/scam';

export function TestCoverageDashboard() {
  const { user, getIdToken } = useAuth();
  const [report, setReport] = useState<TestCoverageDashboardResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadReport = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const token = user ? await getIdToken() : undefined;
      const data = await fetchTestDiagnosticsApi(token);
      setReport(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load automated test telemetry.');
    } finally {
      setLoading(false);
    }
  }, [getIdToken, user]);

  useEffect(() => {
    void loadReport();
  }, [loadReport]);

  const passRate =
    report && report.totalTests > 0
      ? ((report.passedTests / report.totalTests) * 100).toFixed(1)
      : '0.0';

  return (
    <section
      aria-label="Test Coverage Dashboard"
      className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5"
    >
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 text-base font-semibold text-slate-100">
            <FileCheck2 className="w-4 h-4 text-cyan-400" />
            Automated Test Suite Dashboard
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Displays verified Vitest suite execution metrics read directly from the server test report.
          </p>
        </div>

        <button
          type="button"
          disabled={loading}
          onClick={() => void loadReport()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 hover:border-cyan-500/50 text-xs text-slate-200 transition-colors cursor-pointer self-start"
        >
          {loading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RefreshCw className="w-3.5 h-3.5" />}
          Reload Report
        </button>
      </div>

      {error ? (
        <div className="text-xs text-red-300 bg-red-950/30 border border-red-500/40 rounded-lg px-4 py-3">
          {error}
        </div>
      ) : loading && !report ? (
        <div className="h-28 bg-slate-800/40 rounded-lg animate-pulse" />
      ) : report && !report.available ? (
        <div className="bg-[#070C18] border border-slate-800 rounded-lg p-4 text-xs text-slate-400 space-y-1">
          <div className="font-semibold text-slate-200">Test Telemetry Not Generated Yet</div>
          <p>{report.notes[0]}</p>
        </div>
      ) : report ? (
        <div className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="bg-[#070C18] border border-slate-800 rounded-lg p-3.5">
              <div className="text-xs text-slate-400">Test Suites</div>
              <div className="text-2xl font-bold font-mono text-slate-100 mt-1">{report.totalSuites}</div>
            </div>
            <div className="bg-[#070C18] border border-slate-800 rounded-lg p-3.5">
              <div className="text-xs text-slate-400">Passed Tests</div>
              <div className="text-2xl font-bold font-mono text-emerald-400 mt-1">{report.passedTests}</div>
            </div>
            <div className="bg-[#070C18] border border-slate-800 rounded-lg p-3.5">
              <div className="text-xs text-slate-400">Failed / Skipped</div>
              <div className="text-2xl font-bold font-mono text-amber-400 mt-1">
                {report.failedTests} / {report.skippedTests}
              </div>
            </div>
            <div className="bg-[#070C18] border border-slate-800 rounded-lg p-3.5">
              <div className="text-xs text-slate-400">Pass Rate</div>
              <div className="text-2xl font-bold font-mono text-cyan-400 mt-1">{passRate}%</div>
            </div>
          </div>

          <div className="overflow-x-auto bg-[#070C18] border border-slate-800 rounded-lg">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Suite File</th>
                  <th className="py-2.5 px-3 font-medium">Status</th>
                  <th className="py-2.5 px-3 font-medium text-right">Passed</th>
                  <th className="py-2.5 px-3 font-medium text-right">Skipped</th>
                  <th className="py-2.5 px-4 font-medium text-right">Duration</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {report.suites.map((suite) => (
                  <tr key={suite.file}>
                    <td className="py-2.5 px-4 font-mono text-slate-200">{suite.file}</td>
                    <td className="py-2.5 px-3 font-mono">
                      {suite.status === 'passed' ? (
                        <span className="text-emerald-400 inline-flex items-center gap-1">
                          <CheckCircle2 className="w-3.5 h-3.5" /> PASS
                        </span>
                      ) : (
                        <span className="text-red-400 inline-flex items-center gap-1">
                          <XCircle className="w-3.5 h-3.5" /> FAIL
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono text-slate-200">{suite.passed}</td>
                    <td className="py-2.5 px-3 text-right font-mono text-slate-400">{suite.skipped}</td>
                    <td className="py-2.5 px-4 text-right font-mono text-slate-400">{suite.durationMs} ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {report.generatedAt && (
            <div className="text-xs text-slate-500">
              Last automated run: {new Date(report.generatedAt).toLocaleString()} ·{' '}
              {report.notes.join(' ')}
            </div>
          )}
        </div>
      ) : null}
    </section>
  );
}
