import { useEffect, useMemo, useState } from 'react';
import {
  Calendar,
  CheckSquare,
  Clock,
  Download,
  History,
  Loader2,
  Search,
  ShieldAlert,
  Square,
  Trash2,
} from 'lucide-react';
import { AuthGateCard } from '../components/AuthGateCard';
import { useAuth } from '../hooks/useAuth';
import {
  deleteScanFromFirestore,
  getScanDetailsFromFirestore,
  listUserScansFromFirestore,
  toggleRecommendationCompleted,
} from '../services/firestoreService';
import type { PersistedScanRecord, ScanInputType, SupportedLanguage } from '../types/scam';
import { RISK_LABELS_BY_LANG, RISK_META, UI_COPY } from '../utils/i18n';
import { generatePersistedScanPdfReport } from '../utils/pdfReport';
import { type DateRangePreset, filterScansByDateRange } from '../utils/scanFilters';

export function ScanHistoryPage({
  language,
  initialSelectedScanId,
}: {
  language: SupportedLanguage;
  initialSelectedScanId?: string | null;
}) {
  const { user, authReady } = useAuth();
  const [scans, setScans] = useState<PersistedScanRecord[]>([]);
  const [selectedScan, setSelectedScan] = useState<PersistedScanRecord | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [searchTerm, setSearchTerm] = useState('');
  const [typeFilter, setTypeFilter] = useState<'all' | ScanInputType>('all');
  const [viewMode, setViewMode] = useState<'list' | 'timeline'>('list');
  const [datePreset, setDatePreset] = useState<DateRangePreset>('all');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [error, setError] = useState<string | null>(null);
  const copy = UI_COPY[language] || UI_COPY.en;
  const riskLabels = RISK_LABELS_BY_LANG[language] || RISK_LABELS_BY_LANG.en;

  const loadScans = async (uid: string) => {
    setLoading(true);
    setError(null);
    try {
      const items = await listUserScansFromFirestore(uid);
      setScans(items);
      if (initialSelectedScanId) {
        const detail = await getScanDetailsFromFirestore(initialSelectedScanId);
        if (detail) setSelectedScan(detail);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch scan history.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!authReady) return;
    if (!user) {
      setLoading(false);
      return;
    }
    void loadScans(user.uid);
  }, [authReady, user, initialSelectedScanId]);

  if (!user) {
    return <AuthGateCard language={language} />;
  }

  const handleSelect = async (scanId: string) => {
    setLoadingDetail(true);
    setError(null);
    try {
      const detail = await getScanDetailsFromFirestore(scanId);
      setSelectedScan(detail);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load scan details.');
    } finally {
      setLoadingDetail(false);
    }
  };

  const handleDelete = async (scanId: string) => {
    setDeletingId(scanId);
    setError(null);
    try {
      await deleteScanFromFirestore(user.uid, scanId);
      setScans((prev) => prev.filter((s) => s.id !== scanId));
      if (selectedScan?.id === scanId) setSelectedScan(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete scan.');
    } finally {
      setDeletingId(null);
    }
  };

  const handleToggleRec = async (scanId: string, recId: string, current: boolean) => {
    try {
      await toggleRecommendationCompleted(scanId, recId, !current);
      setSelectedScan((prev) =>
        prev
          ? {
              ...prev,
              recommendations: prev.recommendations?.map((r) =>
                r.id === recId ? { ...r, completed: !current } : r
              ),
            }
          : null
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update action item.');
    }
  };

  const dateFiltered = filterScansByDateRange(scans, {
    preset: datePreset,
    startDate,
    endDate,
  });

  const filtered = dateFiltered.filter((s) => {
    const matchesType = typeFilter === 'all' || s.inputType === typeFilter;
    const matchesSearch =
      !searchTerm.trim() ||
      s.inputPreview.toLowerCase().includes(searchTerm.toLowerCase()) ||
      s.scamCategory.toLowerCase().includes(searchTerm.toLowerCase());
    return matchesType && matchesSearch;
  });

  const timelineGroups = useMemo(() => {
    const groups = new Map<string, PersistedScanRecord[]>();
    for (const s of filtered) {
      const dateKey = (s.createdAt || '').slice(0, 10) || 'Unknown';
      const arr = groups.get(dateKey) || [];
      arr.push(s);
      groups.set(dateKey, arr);
    }
    return Array.from(groups.entries()).sort((a, b) => b[0].localeCompare(a[0]));
  }, [filtered]);

  const timelineInsights = useMemo(() => {
    const catMap = new Map<string, number>();
    for (const s of filtered) {
      catMap.set(s.scamCategory, (catMap.get(s.scamCategory) ?? 0) + 1);
    }
    const recurringCategories = Array.from(catMap.entries())
      .filter(([, count]) => count >= 2)
      .sort((a, b) => b[1] - a[1]);

    const sortedAsc = [...filtered].sort((a, b) => a.createdAt.localeCompare(b.createdAt));
    const half = Math.floor(sortedAsc.length / 2);
    const earlierAvg =
      half > 0 ? Math.round(sortedAsc.slice(0, half).reduce((sum, s) => sum + s.riskScore, 0) / half) : null;
    const recentAvg =
      half > 0
        ? Math.round(
            sortedAsc.slice(half).reduce((sum, s) => sum + s.riskScore, 0) / (sortedAsc.length - half)
          )
        : null;

    return { recurringCategories, earlierAvg, recentAvg };
  }, [filtered]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
            {copy.headers.historyTitle}
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            {copy.headers.historySubtitle}
          </p>
        </div>

        <div
          role="group"
          aria-label="History View Mode"
          className="inline-flex items-center gap-1 p-1 bg-[#0B1222] border border-slate-800 rounded-lg self-start"
        >
          <button
            type="button"
            onClick={() => setViewMode('list')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
              viewMode === 'list' ? 'bg-cyan-500 text-slate-950 font-semibold' : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            <History className="w-3.5 h-3.5" />
            Vault List
          </button>
          <button
            type="button"
            onClick={() => setViewMode('timeline')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
              viewMode === 'timeline'
                ? 'bg-cyan-500 text-slate-950 font-semibold'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            <Clock className="w-3.5 h-3.5" />
            Threat Timeline
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="space-y-3">
        <div className="flex flex-col sm:flex-row gap-3 items-stretch sm:items-center justify-between">
          <div className="relative flex-1 max-w-md">
            <Search className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search by preview or category..."
              className="w-full bg-[#0B1222] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded-lg pl-10 pr-4 py-2 text-sm text-slate-100 placeholder:text-slate-600"
            />
          </div>

          <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0B1222] border border-slate-800 rounded-lg self-start">
            {(['all', 'message', 'url', 'email', 'screenshot', 'qr', 'document', 'transcript'] as const).map((t) => (
              <button
                key={t}
                type="button"
                onClick={() => setTypeFilter(t)}
                className={`px-3 py-1.5 rounded-md text-xs font-medium capitalize transition-colors cursor-pointer whitespace-nowrap ${
                  typeFilter === t
                    ? 'bg-cyan-500 text-slate-950 font-semibold'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                {t}
              </button>
            ))}
          </div>
        </div>

        {/* Date Range Filter Bar */}
        <div className="flex flex-wrap items-center gap-2 bg-[#0B1222] border border-slate-800 rounded-lg px-3.5 py-2.5 text-xs">
          <span className="inline-flex items-center gap-1.5 text-slate-400 font-medium mr-1">
            <Calendar className="w-3.5 h-3.5 text-cyan-400" />
            Date Range:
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
              <label className="inline-flex items-center gap-1.5 text-slate-400">
                <span>From</span>
                <input
                  type="date"
                  aria-label="History start date"
                  value={startDate}
                  onChange={(e) => setStartDate(e.target.value)}
                  className="bg-[#070C18] border border-slate-700 rounded px-2 py-1 text-xs text-slate-100"
                />
              </label>
              <label className="inline-flex items-center gap-1.5 text-slate-400">
                <span>To</span>
                <input
                  type="date"
                  aria-label="History end date"
                  value={endDate}
                  onChange={(e) => setEndDate(e.target.value)}
                  className="bg-[#070C18] border border-slate-700 rounded px-2 py-1 text-xs text-slate-100"
                />
              </label>
            </div>
          )}
          {datePreset !== 'all' && (
            <button
              type="button"
              onClick={() => {
                setDatePreset('all');
                setStartDate('');
                setEndDate('');
              }}
              className="ml-auto text-xs text-slate-400 hover:text-cyan-300 cursor-pointer"
            >
              Clear dates
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="text-xs text-red-300 bg-red-950/30 border border-red-500/40 rounded-lg px-4 py-3">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* List or Chronological Threat Timeline */}
        <div className="lg:col-span-5 bg-[#0B1222] border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800/80 flex items-center justify-between text-xs text-slate-400">
            <span className="inline-flex items-center gap-2 font-medium text-slate-200">
              {viewMode === 'timeline' ? (
                <Clock className="w-4 h-4 text-cyan-400" />
              ) : (
                <History className="w-4 h-4 text-cyan-400" />
              )}
              {viewMode === 'timeline' ? `Personal Threat Timeline (${filtered.length})` : `Saved Records (${filtered.length})`}
            </span>
            {viewMode === 'timeline' && timelineInsights.earlierAvg !== null && timelineInsights.recentAvg !== null && (
              <span className="font-mono text-[11px] text-slate-400">
                Trend: {timelineInsights.earlierAvg} → {timelineInsights.recentAvg}/100
              </span>
            )}
          </div>

          {viewMode === 'timeline' && timelineInsights.recurringCategories.length > 0 && (
            <div className="px-5 py-2.5 bg-[#070C18] border-b border-slate-800/80 text-[11px] text-amber-300">
              Recurring pattern:{' '}
              {timelineInsights.recurringCategories
                .slice(0, 2)
                .map(([cat, count]) => `${cat} (${count}x)`)
                .join(' · ')}
            </div>
          )}

          {loading ? (
            <div className="p-5 space-y-3">
              {[1, 2, 3].map((i) => (
                <div key={i} className="h-16 bg-slate-800/40 rounded-lg animate-pulse" />
              ))}
            </div>
          ) : filtered.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-400">
              No scan records match your current filter.
            </div>
          ) : viewMode === 'timeline' ? (
            <div className="max-h-[640px] overflow-y-auto p-4 space-y-5">
              {timelineGroups.map(([dateKey, items]) => (
                <div key={dateKey} className="space-y-2">
                  <div className="text-[11px] font-mono font-semibold text-cyan-400 sticky top-0 bg-[#0B1222] py-1">
                    {dateKey} ({items.length} scan{items.length > 1 ? 's' : ''})
                  </div>
                  <div className="pl-3 border-l border-slate-800 space-y-2">
                    {items.map((scan) => {
                      const meta = RISK_META[scan.riskLevel];
                      const isSelected = selectedScan?.id === scan.id;
                      return (
                        <button
                          key={scan.id}
                          type="button"
                          onClick={() => void handleSelect(scan.id)}
                          className={`w-full text-left p-3 rounded-lg border transition-colors cursor-pointer space-y-1 ${
                            isSelected
                              ? 'bg-cyan-500/10 border-cyan-500/40'
                              : 'bg-[#070C18] border-slate-800/80 hover:border-slate-700'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2 text-xs">
                            <span className={`font-semibold ${meta.textColor}`}>
                              {scan.riskScore}/100 · {scan.scamCategory}
                            </span>
                            <span className="font-mono text-[11px] text-slate-500 uppercase">
                              {scan.inputType}
                            </span>
                          </div>
                          <div className="text-xs text-slate-300 truncate">{scan.inputPreview}</div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="divide-y divide-slate-800/80 max-h-[640px] overflow-y-auto">
              {filtered.map((scan) => {
                const meta = RISK_META[scan.riskLevel];
                const isSelected = selectedScan?.id === scan.id;
                return (
                  <div
                    key={scan.id}
                    className={`p-4 flex items-start justify-between gap-3 transition-colors ${
                      isSelected ? 'bg-cyan-500/10' : 'hover:bg-slate-800/30'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => void handleSelect(scan.id)}
                      className="text-left flex-1 min-w-0 space-y-1 cursor-pointer"
                    >
                      <div className="flex items-center gap-2 text-xs">
                        <span className={`font-semibold ${meta.textColor}`}>
                          {scan.riskScore}/100 · {riskLabels[scan.riskLevel] || meta.label}
                        </span>
                        <span className="text-slate-600">·</span>
                        <span className="font-mono uppercase text-slate-400">{scan.inputType}</span>
                      </div>
                      <div className="text-sm font-medium text-slate-200 truncate">
                        {scan.scamCategory}
                      </div>
                      <div className="text-xs text-slate-400 truncate">{scan.inputPreview}</div>
                      <div className="text-xs font-mono text-slate-500">
                        {new Date(scan.createdAt).toLocaleString()}
                      </div>
                    </button>

                    <button
                      type="button"
                      disabled={deletingId === scan.id}
                      onClick={() => void handleDelete(scan.id)}
                      aria-label={`Delete scan ${scan.id}`}
                      className="p-2 rounded-lg text-slate-500 hover:text-red-400 hover:bg-red-950/30 transition-colors cursor-pointer shrink-0"
                    >
                      {deletingId === scan.id ? (
                        <Loader2 className="w-4 h-4 animate-spin" />
                      ) : (
                        <Trash2 className="w-4 h-4" />
                      )}
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Detail View */}
        <div className="lg:col-span-7 bg-[#0B1222] border border-slate-800 rounded-xl p-6">
          {loadingDetail ? (
            <div className="h-64 flex items-center justify-center text-xs text-slate-400">
              <Loader2 className="w-4 h-4 animate-spin mr-2" />
              Loading scan details...
            </div>
          ) : !selectedScan ? (
            <div className="h-64 flex flex-col items-center justify-center text-center space-y-2 text-slate-400">
              <ShieldAlert className="w-8 h-8 text-slate-600" />
              <div className="text-sm font-medium text-slate-300">Select a scan record</div>
              <p className="text-xs max-w-sm">
                Click any scan on the left to inspect its full 5-part explainable assessment, indicators, and saved action checklist.
              </p>
            </div>
          ) : (
            <div className="space-y-6">
              <div className="flex items-start justify-between gap-4 border-b border-slate-800/80 pb-4 flex-wrap">
                <div>
                  <div className="text-xs font-mono text-slate-400">
                    {selectedScan.inputType.toUpperCase()} · Confidence {Math.round(selectedScan.confidence * 100)}% · Evidence: {selectedScan.evidenceStrength}
                  </div>
                  <h2 className="text-xl font-bold text-slate-100 mt-1">
                    {selectedScan.scamCategory}
                  </h2>
                </div>
                <div className="flex items-center gap-4">
                  <button
                    type="button"
                    onClick={() => void generatePersistedScanPdfReport(selectedScan)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#070C18] hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-medium cursor-pointer whitespace-nowrap"
                  >
                    <Download className="w-3.5 h-3.5 text-cyan-400" />
                    Export PDF
                  </button>
                  <div className="text-right">
                    <div className={`text-2xl font-bold font-mono tabular-nums ${RISK_META[selectedScan.riskLevel].textColor}`}>
                      {selectedScan.riskScore}/100
                    </div>
                    <div className={`text-xs font-medium ${RISK_META[selectedScan.riskLevel].textColor}`}>
                      {riskLabels[selectedScan.riskLevel] || RISK_META[selectedScan.riskLevel].label}
                    </div>
                  </div>
                </div>
              </div>

              <div className="space-y-2">
                <div className="text-xs text-slate-400">Sanitized Input Preview</div>
                <div className="bg-[#070C18] border border-slate-800/80 rounded-lg p-3 text-xs text-slate-300 break-words">
                  {selectedScan.inputPreview}
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs border-t border-slate-800/80 pt-4">
                <div>
                  <div className="font-semibold text-cyan-400 mb-1">What was detected</div>
                  <p className="text-slate-300 leading-relaxed">{selectedScan.explanationWhat}</p>
                </div>
                <div>
                  <div className="font-semibold text-cyan-400 mb-1">Why suspicious</div>
                  <p className="text-slate-300 leading-relaxed">{selectedScan.explanationWhy}</p>
                </div>
                <div>
                  <div className="font-semibold text-cyan-400 mb-1">Concerning parts</div>
                  <p className="text-slate-300 leading-relaxed">{selectedScan.explanationConcern}</p>
                </div>
                <div>
                  <div className="font-semibold text-cyan-400 mb-1">Potential risk</div>
                  <p className="text-slate-300 leading-relaxed">{selectedScan.explanationRisk}</p>
                </div>
              </div>

              {selectedScan.indicators && selectedScan.indicators.length > 0 && (
                <div className="border-t border-slate-800/80 pt-4 space-y-2.5">
                  <div className="text-xs font-semibold text-slate-200">
                    Stored Indicators ({selectedScan.indicators.length})
                  </div>
                  {selectedScan.indicators.map((ind) => (
                    <div key={ind.id} className="bg-[#070C18] border border-slate-800/80 rounded-lg p-3 text-xs space-y-1">
                      <div className="font-semibold text-slate-200">
                        {ind.name} <span className="font-mono text-slate-400">({ind.severity})</span>
                      </div>
                      <div className="font-mono text-cyan-300">&ldquo;{ind.evidence}&rdquo;</div>
                      <div className="text-slate-400">{ind.explanation}</div>
                    </div>
                  ))}
                </div>
              )}

              {selectedScan.recommendations && selectedScan.recommendations.length > 0 && (
                <div className="border-t border-slate-800/80 pt-4 space-y-2">
                  <div className="text-xs font-semibold text-slate-200">
                    Safety Action Checklist
                  </div>
                  {selectedScan.recommendations.map((rec) => (
                    <button
                      key={rec.id}
                      type="button"
                      onClick={() => void handleToggleRec(selectedScan.id, rec.id, rec.completed)}
                      className="w-full text-left flex items-start gap-2.5 p-2.5 rounded-lg bg-[#070C18] border border-slate-800/80 hover:border-slate-700 text-xs cursor-pointer"
                    >
                      {rec.completed ? (
                        <CheckSquare className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                      ) : (
                        <Square className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
                      )}
                      <span className={rec.completed ? 'line-through text-slate-500' : 'text-slate-200'}>
                        {rec.actionText}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
