import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  ArrowRight,
  Calendar,
  Image as ImageIcon,
  Link2,
  Mail,
  MessageSquareWarning,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { AuthGateCard } from '../components/AuthGateCard';
import { useAuth } from '../hooks/useAuth';
import { listUserScansFromFirestore, purgeExpiredScans } from '../services/firestoreService';
import type { PersistedScanRecord, SupportedLanguage } from '../types/scam';
import { type PageId, RISK_LABELS_BY_LANG, RISK_META, UI_COPY } from '../utils/i18n';
import { type DateRangePreset, filterScansByDateRange } from '../utils/scanFilters';

export function DashboardPage({
  language,
  onNavigate,
  onSelectScan,
}: {
  language: SupportedLanguage;
  onNavigate: (page: PageId) => void;
  onSelectScan: (scanId: string) => void;
}) {
  const { user, authReady, settings } = useAuth();
  const [scans, setScans] = useState<PersistedScanRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [datePreset, setDatePreset] = useState<DateRangePreset>('all');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');

  useEffect(() => {
    if (!authReady) return;
    if (!user) {
      setLoading(false);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setError(null);

    const retentionDays = settings?.dataRetentionDays ?? 90;
    const syncScans = async () => {
      if (typeof purgeExpiredScans === 'function' && retentionDays >= 7) {
        await purgeExpiredScans(user.uid, retentionDays).catch(() => 0);
      }
      const items = await listUserScansFromFirestore(user.uid);
      if (!cancelled) setScans(items);
    };

    syncScans()
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Unable to load dashboard records.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [authReady, user, settings?.dataRetentionDays]);

  const filteredScans = useMemo(
    () =>
      filterScansByDateRange(scans, {
        preset: datePreset,
        startDate,
        endDate,
      }),
    [scans, datePreset, startDate, endDate]
  );

  if (!authReady) {
    return (
      <div className="space-y-4">
        <div className="h-28 bg-[#0B1222] border border-slate-800 rounded-xl animate-pulse" />
        <div className="h-64 bg-[#0B1222] border border-slate-800 rounded-xl animate-pulse" />
      </div>
    );
  }

  if (!user) {
    return <AuthGateCard language={language} />;
  }

  const totalScans = filteredScans.length;
  const highRiskCount = filteredScans.filter((s) => s.riskLevel === 'high' || s.riskLevel === 'critical').length;
  const avgScore =
    totalScans > 0
      ? Math.round(filteredScans.reduce((sum, s) => sum + s.riskScore, 0) / totalScans)
      : 0;
  const lowRiskCount = filteredScans.filter((s) => s.riskLevel === 'low').length;

  const copy = UI_COPY[language] || UI_COPY.en;
  const riskLabels = RISK_LABELS_BY_LANG[language] || RISK_LABELS_BY_LANG.en;

  return (
    <div className="space-y-8">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
            {copy.headers.dashboardTitle}
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            {copy.headers.dashboardSubtitle}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 self-start">
          <div className="flex flex-wrap items-center gap-1.5 bg-[#0B1222] border border-slate-800 rounded-lg px-3 py-1.5 text-xs">
            <Calendar className="w-3.5 h-3.5 text-cyan-400" />
            {(
              [
                ['all', 'All Time'],
                ['7d', '7d'],
                ['30d', '30d'],
                ['custom', 'Custom'],
              ] as const
            ).map(([presetVal, label]) => (
              <button
                key={presetVal}
                type="button"
                onClick={() => setDatePreset(presetVal)}
                className={`px-2 py-1 rounded text-xs transition-colors cursor-pointer ${
                  datePreset === presetVal
                    ? 'bg-cyan-500/20 border border-cyan-500/50 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
            {datePreset === 'custom' && (
              <div className="flex items-center gap-1.5 ml-1">
                <input
                  type="date"
                  aria-label="Dashboard start date"
                  value={startDate}
                  onChange={(e) => setStartDate(e.target.value)}
                  className="bg-[#070C18] border border-slate-700 rounded px-2 py-0.5 text-xs text-slate-100"
                />
                <input
                  type="date"
                  aria-label="Dashboard end date"
                  value={endDate}
                  onChange={(e) => setEndDate(e.target.value)}
                  className="bg-[#070C18] border border-slate-700 rounded px-2 py-0.5 text-xs text-slate-100"
                />
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={() => onNavigate('scan-message')}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition-colors cursor-pointer whitespace-nowrap"
          >
            New Message Scan
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {error && (
        <div className="bg-red-950/30 border border-red-500/40 rounded-xl p-4 text-sm text-red-300">
          {error}
        </div>
      )}

      {/* Real Scan KPI Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-5 space-y-1">
          <div className="text-xs text-slate-400">Total Saved Scans</div>
          <div className="text-3xl font-bold font-mono tabular-nums text-slate-100">
            {loading ? '—' : totalScans}
          </div>
          <div className="text-xs text-slate-500">From your private vault</div>
        </div>
        <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-5 space-y-1">
          <div className="text-xs text-slate-400">High & Critical Detections</div>
          <div className="text-3xl font-bold font-mono tabular-nums text-red-400">
            {loading ? '—' : highRiskCount}
          </div>
          <div className="text-xs text-slate-500">Score 50–100 flagged</div>
        </div>
        <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-5 space-y-1">
          <div className="text-xs text-slate-400">Average Risk Score</div>
          <div className="text-3xl font-bold font-mono tabular-nums text-cyan-400">
            {loading ? '—' : `${avgScore}/100`}
          </div>
          <div className="text-xs text-slate-500">Across recorded scans</div>
        </div>
        <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-5 space-y-1">
          <div className="text-xs text-slate-400">Low-Risk Assessments</div>
          <div className="text-3xl font-bold font-mono tabular-nums text-emerald-400">
            {loading ? '—' : lowRiskCount}
          </div>
          <div className="text-xs text-slate-500">Score 0–24</div>
        </div>
      </div>

      {/* Quick Launch Scanners */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          {
            id: 'scan-message' as PageId,
            title: 'Message Scanner',
            desc: 'Analyze SMS, WhatsApp, job, or UPI payment texts.',
            icon: MessageSquareWarning,
          },
          {
            id: 'scan-url' as PageId,
            title: 'Website & URL Scanner',
            desc: 'Inspect lookalike domains and redirect hops safely.',
            icon: Link2,
          },
          {
            id: 'scan-email' as PageId,
            title: 'Email Analyzer',
            desc: 'Check sender identity mismatches and attachments.',
            icon: Mail,
          },
          {
            id: 'scan-screenshot' as PageId,
            title: 'Screenshot OCR',
            desc: 'Extract text from PNG/JPEG screenshots for analysis.',
            icon: ImageIcon,
          },
        ].map((tool) => {
          const Icon = tool.icon;
          return (
            <button
              key={tool.id}
              type="button"
              onClick={() => onNavigate(tool.id)}
              className="text-left bg-[#0B1222] hover:bg-[#101A30] border border-slate-800 hover:border-cyan-500/40 rounded-xl p-5 space-y-2 transition-colors cursor-pointer"
            >
              <Icon className="w-5 h-5 text-cyan-400" />
              <div className="text-sm font-semibold text-slate-100">{tool.title}</div>
              <p className="text-xs text-slate-400 leading-relaxed">{tool.desc}</p>
            </button>
          );
        })}
      </div>

      {/* Recent Scan Activity Table */}
      <div className="bg-[#0B1222] border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800/80 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-400" />
            <h2 className="text-base font-semibold text-slate-100">Recent Scan Activity</h2>
          </div>
          {scans.length > 0 && (
            <button
              type="button"
              onClick={() => onNavigate('history')}
              className="text-xs font-medium text-cyan-400 hover:text-cyan-300 cursor-pointer"
            >
              View All History →
            </button>
          )}
        </div>

        {loading ? (
          <div className="p-6 space-y-3">
            {[1, 2, 3].map((row) => (
              <div key={row} className="h-10 bg-slate-800/50 rounded animate-pulse" />
            ))}
          </div>
        ) : filteredScans.length === 0 ? (
          <div className="p-10 text-center space-y-4">
            <ShieldCheck className="w-10 h-10 text-slate-500 mx-auto" />
            <div className="space-y-1">
              <h3 className="text-sm font-semibold text-slate-200">
                {scans.length === 0 ? 'No scans recorded yet' : 'No scans match the selected date window'}
              </h3>
              <p className="text-xs text-slate-400 max-w-md mx-auto">
                {scans.length === 0
                  ? 'Run a message, URL, email, or screenshot scan to see your calibrated risk history and threat intelligence analytics here.'
                  : 'Switch the date filter above to inspect scans from another time range.'}
              </p>
            </div>
            {scans.length === 0 && (
              <button
                type="button"
                onClick={() => onNavigate('scan-message')}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition-colors cursor-pointer"
              >
                Scan Your First Message
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800/80 text-xs text-slate-400">
                  <th className="py-3 px-6 font-medium">Type & Category</th>
                  <th className="py-3 px-4 font-medium">Sanitized Preview</th>
                  <th className="py-3 px-4 font-medium text-right">Score</th>
                  <th className="py-3 px-4 font-medium">Risk Level</th>
                  <th className="py-3 px-6 font-medium text-right">Date</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-xs">
                {filteredScans.slice(0, 8).map((scan) => {
                  const meta = RISK_META[scan.riskLevel];
                  return (
                    <tr
                      key={scan.id}
                      onClick={() => onSelectScan(scan.id)}
                      className="hover:bg-slate-800/40 transition-colors cursor-pointer"
                    >
                      <td className="py-3.5 px-6 whitespace-nowrap">
                        <span className="font-mono text-slate-300 uppercase">{scan.inputType}</span>
                        <span className="mx-1.5 text-slate-600">·</span>
                        <span className="text-slate-400">{scan.scamCategory}</span>
                      </td>
                      <td className="py-3.5 px-4 max-w-xs truncate text-slate-300">
                        {scan.inputPreview}
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono tabular-nums font-semibold text-slate-100">
                        {scan.riskScore}/100
                      </td>
                      <td className={`py-3.5 px-4 font-medium whitespace-nowrap ${meta.textColor}`}>
                        <ShieldAlert className="w-3.5 h-3.5 inline mr-1.5" />
                        {riskLabels[scan.riskLevel] || meta.label}
                      </td>
                      <td className="py-3.5 px-6 text-right font-mono tabular-nums text-slate-400 whitespace-nowrap">
                        {new Date(scan.createdAt).toLocaleDateString()}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
