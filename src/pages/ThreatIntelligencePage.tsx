import { useEffect, useMemo, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Activity, AlertTriangle, BarChart3, Calendar, MapPin, ShieldCheck } from 'lucide-react';
import type { EvaluationMetrics } from '../../ml/evaluation/evaluate';
import { AuthGateCard } from '../components/AuthGateCard';
import { ScamRelationshipGraph } from '../components/ScamRelationshipGraph';
import { useAuth } from '../hooks/useAuth';
import { fetchMlEvaluationApi } from '../services/apiClient';
import {
  type AggregatedWarningIndicator,
  fetchCommonIndicatorsForScans,
  listUserScansFromFirestore,
} from '../services/firestoreService';
import type { PersistedScanRecord, SupportedLanguage } from '../types/scam';
import { UI_COPY } from '../utils/i18n';
import { type DateRangePreset, filterScansByDateRange } from '../utils/scanFilters';

const PUBLIC_REGIONAL_TREND_VECTORS = [
  {
    region: 'India (MHA I4C / CERT-In)',
    primaryVectors: 'Reverse-UPI QR Collect, TRAI/Customs Digital Arrest, Prepaid Task Fraud',
    advisoryRef: 'Helpline 1930 · cybercrime.gov.in (Updated Q4)',
  },
  {
    region: 'North America (FTC / FBI IC3)',
    primaryVectors: 'Executive Gift-Card BEC, Fake Tech-Support Popups, Package Smishing',
    advisoryRef: 'reportfraud.ftc.gov · ic3.gov',
  },
  {
    region: 'UK & Europe (NCSC / Action Fraud)',
    primaryVectors: 'Authorized Push Payment (APP) Bank Spoofing, HMRC Tax Refund Links',
    advisoryRef: 'Dial 159 (UK Banks) · report.ncsc.gov.uk',
  },
];

export function ThreatIntelligencePage({ language }: { language: SupportedLanguage }) {
  const { user, authReady } = useAuth();
  const [scans, setScans] = useState<PersistedScanRecord[]>([]);
  const [commonIndicators, setCommonIndicators] = useState<AggregatedWarningIndicator[]>([]);
  const [loadingIndicators, setLoadingIndicators] = useState(false);
  const [mlMetrics, setMlMetrics] = useState<EvaluationMetrics | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [datePreset, setDatePreset] = useState<DateRangePreset>('all');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const copy = UI_COPY[language] || UI_COPY.en;

  useEffect(() => {
    let cancelled = false;
    fetchMlEvaluationApi()
      .then((metrics) => {
        if (!cancelled) setMlMetrics(metrics);
      })
      .catch(() => {});

    if (!authReady) return;
    if (!user) {
      setLoading(false);
      return;
    }

    setLoading(true);
    listUserScansFromFirestore(user.uid)
      .then((items) => {
        if (!cancelled) setScans(items);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Unable to load threat analytics.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [authReady, user]);

  const filteredScans = useMemo(
    () =>
      filterScansByDateRange(scans, {
        preset: datePreset,
        startDate,
        endDate,
      }),
    [scans, datePreset, startDate, endDate]
  );

  useEffect(() => {
    if (!user || filteredScans.length === 0) {
      setCommonIndicators([]);
      return;
    }

    let cancelled = false;
    setLoadingIndicators(true);
    fetchCommonIndicatorsForScans(user.uid, filteredScans)
      .then((aggregated) => {
        if (!cancelled) setCommonIndicators(aggregated);
      })
      .catch(() => {
        if (!cancelled) setCommonIndicators([]);
      })
      .finally(() => {
        if (!cancelled) setLoadingIndicators(false);
      });

    return () => {
      cancelled = true;
    };
  }, [user, filteredScans]);

  if (!user) {
    return <AuthGateCard language={language} />;
  }

  const riskDistData = [
    { name: 'Low', count: filteredScans.filter((s) => s.riskLevel === 'low').length, color: '#10B981' },
    { name: 'Medium', count: filteredScans.filter((s) => s.riskLevel === 'medium').length, color: '#F59E0B' },
    { name: 'High', count: filteredScans.filter((s) => s.riskLevel === 'high').length, color: '#F97316' },
    { name: 'Critical', count: filteredScans.filter((s) => s.riskLevel === 'critical').length, color: '#EF4444' },
  ];

  const categoryCounts = new Map<string, number>();
  const channelCounts = new Map<string, { total: number; highRisk: number }>();
  const trendMap = new Map<string, { date: string; total: number; highRisk: number }>();

  for (const s of filteredScans) {
    categoryCounts.set(s.scamCategory, (categoryCounts.get(s.scamCategory) ?? 0) + 1);
    const curChan = channelCounts.get(s.inputType) || { total: 0, highRisk: 0 };
    curChan.total += 1;
    if (s.riskLevel === 'high' || s.riskLevel === 'critical') curChan.highRisk += 1;
    channelCounts.set(s.inputType, curChan);

    const d = s.createdAt.slice(0, 10);
    const cur = trendMap.get(d) || { date: d, total: 0, highRisk: 0 };
    cur.total += 1;
    if (s.riskLevel === 'high' || s.riskLevel === 'critical') cur.highRisk += 1;
    trendMap.set(d, cur);
  }

  const categoryData = Array.from(categoryCounts.entries())
    .map(([category, count]) => ({ category: category.slice(0, 24), count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 6);

  const channelSummary = Array.from(channelCounts.entries()).sort((a, b) => b[1].total - a[1].total);
  const trendData = Array.from(trendMap.values()).sort((a, b) => a.date.localeCompare(b.date)).slice(-14);
  const maxIndicatorCount = Math.max(1, ...commonIndicators.map((i) => i.count));

  return (
    <div className="space-y-8">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
            {copy.headers.intelTitle}
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            {copy.headers.intelSubtitle}
          </p>
        </div>

        {/* Date Range Filter Controls */}
        <div className="flex flex-wrap items-center gap-2 bg-[#0B1222] border border-slate-800 rounded-lg px-3.5 py-2 text-xs self-start">
          <span className="inline-flex items-center gap-1.5 text-slate-400 font-medium">
            <Calendar className="w-3.5 h-3.5 text-cyan-400" />
            Range:
          </span>
          {(
            [
              ['all', 'All Time'],
              ['7d', 'Last 7 Days'],
              ['30d', 'Last 30 Days'],
              ['custom', 'Custom'],
            ] as const
          ).map(([presetVal, label]) => (
            <button
              key={presetVal}
              type="button"
              onClick={() => setDatePreset(presetVal)}
              className={`px-2.5 py-1 rounded text-xs transition-colors cursor-pointer ${
                datePreset === presetVal
                  ? 'bg-cyan-500/20 border border-cyan-500/50 text-cyan-300 font-semibold'
                  : 'border border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
          {datePreset === 'custom' && (
            <div className="flex flex-wrap items-center gap-2 ml-1">
              <input
                type="date"
                aria-label="Intelligence start date"
                value={startDate}
                onChange={(e) => setStartDate(e.target.value)}
                className="bg-[#070C18] border border-slate-700 rounded px-2 py-1 text-xs text-slate-100"
              />
              <span className="text-slate-500">to</span>
              <input
                type="date"
                aria-label="Intelligence end date"
                value={endDate}
                onChange={(e) => setEndDate(e.target.value)}
                className="bg-[#070C18] border border-slate-700 rounded px-2 py-1 text-xs text-slate-100"
              />
            </div>
          )}
        </div>
      </div>

      {error && (
        <div className="text-xs text-red-300 bg-red-950/30 border border-red-500/40 rounded-lg px-4 py-3">
          {error}
        </div>
      )}

      {/* Charts from Real Scan Data */}
      {loading ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="h-72 bg-[#0B1222] border border-slate-800 rounded-xl animate-pulse" />
          <div className="h-72 bg-[#0B1222] border border-slate-800 rounded-xl animate-pulse" />
        </div>
      ) : filteredScans.length === 0 ? (
        <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-10 text-center space-y-2">
          <BarChart3 className="w-8 h-8 text-slate-500 mx-auto" />
          <div className="text-sm font-semibold text-slate-200">
            {scans.length === 0 ? 'No scan analytics yet' : 'No scans found in selected date range'}
          </div>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            {scans.length === 0
              ? 'Threat Intelligence never fabricates synthetic statistics. Run scans in any scanner module to populate real risk and category distributions.'
              : 'Adjust the date range selector above to inspect scans from another time period.'}
          </p>
        </div>
      ) : (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100">Risk Severity Distribution</h2>
                <span className="text-xs font-mono text-slate-400">{filteredScans.length} scans</span>
              </div>
              <div className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={riskDistData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                    <XAxis dataKey="name" stroke="#94A3B8" fontSize={12} />
                    <YAxis stroke="#94A3B8" fontSize={12} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#070C18',
                        borderColor: '#334155',
                        color: '#F1F5F9',
                        fontSize: '12px',
                      }}
                    />
                    <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                      {riskDistData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100">Daily Scan & High-Risk Trend</h2>
                <span className="text-xs font-mono text-slate-400">Last 14 active days</span>
              </div>
              <div className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={trendData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                    <XAxis dataKey="date" stroke="#94A3B8" fontSize={11} />
                    <YAxis stroke="#94A3B8" fontSize={12} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#070C18',
                        borderColor: '#334155',
                        color: '#F1F5F9',
                        fontSize: '12px',
                      }}
                    />
                    <Area type="monotone" dataKey="total" name="Total Scans" stroke="#22D3EE" fill="#22D3EE" fillOpacity={0.18} />
                    <Area type="monotone" dataKey="highRisk" name="High/Critical" stroke="#EF4444" fill="#EF4444" fillOpacity={0.18} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-4">
              <h2 className="text-sm font-semibold text-slate-100">Detected Scam Categories</h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {categoryData.map((item) => (
                  <div key={item.category} className="bg-[#070C18] border border-slate-800/80 rounded-lg p-3.5 flex items-center justify-between">
                    <span className="text-xs text-slate-200 truncate pr-3">{item.category}</span>
                    <span className="font-mono tabular-nums text-sm font-semibold text-cyan-400">
                      {item.count}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 text-amber-400" />
                  <h2 className="text-sm font-semibold text-slate-100">Common Warning Indicators</h2>
                </div>
                <span className="text-xs font-mono text-slate-500">Top recurring signals</span>
              </div>

              {loadingIndicators ? (
                <div className="space-y-2.5">
                  {[1, 2, 3].map((idx) => (
                    <div key={idx} className="h-8 bg-slate-800/50 rounded animate-pulse" />
                  ))}
                </div>
              ) : commonIndicators.length === 0 ? (
                <p className="text-xs text-slate-400">
                  No recurring warning indicators recorded across the selected scans.
                </p>
              ) : (
                <div className="space-y-3">
                  {commonIndicators.map((ind) => {
                    const pct = Math.max(8, Math.round((ind.count / maxIndicatorCount) * 100));
                    const barColor =
                      ind.severity === 'critical'
                        ? 'bg-red-500'
                        : ind.severity === 'high'
                          ? 'bg-orange-500'
                          : ind.severity === 'medium'
                            ? 'bg-amber-500'
                            : 'bg-emerald-500';
                    return (
                      <div key={ind.name} className="space-y-1">
                        <div className="flex items-center justify-between text-xs gap-2">
                          <span className="text-slate-200 truncate">{ind.name}</span>
                          <span className="font-mono tabular-nums text-slate-400 shrink-0">
                            {ind.count}x · {ind.severity}
                          </span>
                        </div>
                        <div className="w-full h-1.5 rounded-full bg-slate-800 overflow-hidden">
                          <div className={`h-full ${barColor}`} style={{ width: `${pct}%` }} />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          {/* Feature 19: Scam Relationship Graph */}
          <ScamRelationshipGraph scans={filteredScans} />

          {/* Feature 16: Privacy-Protected Scam Trend Map & Channel Matrix */}
          <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <MapPin className="w-4 h-4 text-cyan-400" />
                <h2 className="text-base font-semibold text-slate-100">
                  Privacy-Protected Scam Trend Map & Channel Exposure
                </h2>
              </div>
              <span className="text-[11px] font-mono text-emerald-300">
                Zero GPS tracking · Zero cross-user telemetry
              </span>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
              <div className="lg:col-span-5 space-y-2.5">
                <div className="text-xs font-semibold text-slate-300">
                  Your Vault Channel Breakdown
                </div>
                {channelSummary.map(([chan, stats]) => (
                  <div
                    key={chan}
                    className="bg-[#070C18] border border-slate-800 rounded-lg px-3.5 py-2.5 flex items-center justify-between text-xs"
                  >
                    <span className="font-mono uppercase text-slate-200">{chan}</span>
                    <span className="font-mono tabular-nums text-slate-400">
                      {stats.total} total ·{' '}
                      <span className={stats.highRisk > 0 ? 'text-red-400' : 'text-emerald-400'}>
                        {stats.highRisk} high-risk
                      </span>
                    </span>
                  </div>
                ))}
              </div>

              <div className="lg:col-span-7 space-y-2.5">
                <div className="text-xs font-semibold text-slate-300">
                  Cited Public Regional Threat Vectors (Informational Advisories)
                </div>
                <div className="space-y-2.5">
                  {PUBLIC_REGIONAL_TREND_VECTORS.map((row) => (
                    <div
                      key={row.region}
                      className="bg-[#070C18] border border-slate-800 rounded-lg p-3.5 space-y-1 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-cyan-300">{row.region}</span>
                        <span className="font-mono text-[11px] text-slate-500">{row.advisoryRef}</span>
                      </div>
                      <p className="text-slate-300">{row.primaryVectors}</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Measured ML Classifier Evaluation Report */}
      {mlMetrics && (
        <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Activity className="w-4 h-4 text-cyan-400" />
              <h2 className="text-base font-semibold text-slate-100">
                ML Classifier Held-Out Evaluation Metrics
              </h2>
            </div>
            <span className="text-xs font-mono text-slate-400">
              {mlMetrics.modelName} · {mlMetrics.trainSamples} train / {mlMetrics.testSamples} test
            </span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 border-t border-slate-800/80 pt-4">
            <div>
              <div className="text-xs text-slate-400">Accuracy</div>
              <div className="text-2xl font-bold font-mono tabular-nums text-slate-100 mt-1">
                {(mlMetrics.accuracy * 100).toFixed(1)}%
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-400">Precision</div>
              <div className="text-2xl font-bold font-mono tabular-nums text-cyan-400 mt-1">
                {(mlMetrics.precision * 100).toFixed(1)}%
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-400">Recall</div>
              <div className="text-2xl font-bold font-mono tabular-nums text-emerald-400 mt-1">
                {(mlMetrics.recall * 100).toFixed(1)}%
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-400">F1-Score</div>
              <div className="text-2xl font-bold font-mono tabular-nums text-slate-100 mt-1">
                {(mlMetrics.f1Score * 100).toFixed(1)}%
              </div>
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs border-t border-slate-800/80 pt-4">
            <div className="bg-[#070C18] border border-slate-800/80 rounded-lg p-3">
              <span className="text-slate-400">True Positives (Scam): </span>
              <span className="font-mono font-semibold text-emerald-400">{mlMetrics.confusionMatrix.truePositives}</span>
            </div>
            <div className="bg-[#070C18] border border-slate-800/80 rounded-lg p-3">
              <span className="text-slate-400">True Negatives (Safe): </span>
              <span className="font-mono font-semibold text-emerald-400">{mlMetrics.confusionMatrix.trueNegatives}</span>
            </div>
            <div className="bg-[#070C18] border border-slate-800/80 rounded-lg p-3">
              <span className="text-slate-400">False Positives: </span>
              <span className="font-mono font-semibold text-amber-400">{mlMetrics.confusionMatrix.falsePositives}</span>
            </div>
            <div className="bg-[#070C18] border border-slate-800/80 rounded-lg p-3">
              <span className="text-slate-400">False Negatives: </span>
              <span className="font-mono font-semibold text-red-400">{mlMetrics.confusionMatrix.falseNegatives}</span>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs border-t border-slate-800/80 pt-4">
            {mlMetrics.supportedLanguages.map((langCode) => {
              const langStats = mlMetrics.byLanguage[langCode];
              if (!langStats) return null;
              const langLabel =
                langCode === 'en' ? 'English (EN)' : langCode === 'hi' ? 'Hindi (HI)' : 'Tamil (TA)';
              return (
                <div
                  key={langCode}
                  className="bg-[#070C18] border border-slate-800/80 rounded-lg p-3 flex items-center justify-between"
                >
                  <div>
                    <div className="text-slate-200 font-medium">{langLabel}</div>
                    <div className="text-[11px] text-slate-500">
                      {langStats.totalSamples} samples ({langStats.testSamples} held-out)
                    </div>
                  </div>
                  <div className="text-right font-mono tabular-nums">
                    <div className="text-cyan-400 font-semibold">
                      {(langStats.accuracy * 100).toFixed(1)}% acc · F1 {(langStats.f1Score * 100).toFixed(1)}%
                    </div>
                    <div className="text-[11px] text-slate-400">
                      P {(langStats.precision * 100).toFixed(0)}% · R {(langStats.recall * 100).toFixed(0)}%
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          <div className="flex items-center gap-2 text-xs text-slate-400">
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>
              Metrics are computed live against a source-and-category grouped held-out split ({mlMetrics.splitMethod}) of {mlMetrics.totalSamples} labeled samples ({mlMetrics.vocabularySize} Unicode unigram+bigram features). Note: held-out dataset metrics reflect controlled benchmarks and do not guarantee live-world accuracy.
            </span>
          </div>
        </div>
      )}
    </div>
  );
}
