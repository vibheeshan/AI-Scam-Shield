import { useEffect, useState } from 'react';
import { Activity, CheckCircle2, Loader2, RefreshCw, ServerCrash, Slash } from 'lucide-react';
import { fetchHealthApi } from '../services/apiClient';
import type { HealthMonitorResponse, ServiceAvailability } from '../types/scam';

function statusStyle(status: ServiceAvailability): {
  label: string;
  textColor: string;
  borderColor: string;
} {
  if (status === 'operational') {
    return {
      label: 'OPERATIONAL',
      textColor: 'text-emerald-400',
      borderColor: 'border-emerald-500/30',
    };
  }
  if (status === 'disabled') {
    return {
      label: 'DISABLED',
      textColor: 'text-slate-400',
      borderColor: 'border-slate-700',
    };
  }
  return {
    label: 'UNAVAILABLE',
    textColor: 'text-amber-400',
    borderColor: 'border-amber-500/30',
  };
}

export function ApiHealthMonitor() {
  const [health, setHealth] = useState<HealthMonitorResponse | null>(null);
  const [latencyMs, setLatencyMs] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadHealth = async (forceRefresh = false) => {
    setLoading(true);
    setError(null);
    const started = performance.now();
    try {
      const data = await fetchHealthApi(forceRefresh);
      setLatencyMs(Math.max(1, Math.round(performance.now() - started)));
      setHealth(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach /api/health');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadHealth(false);
  }, []);

  return (
    <section
      aria-label="API Health Monitor"
      className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5"
    >
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-base font-semibold text-slate-100">
            <Activity className="w-4 h-4 text-cyan-400" />
            API & Service Health Monitor
          </div>
          <p className="text-xs text-slate-400">
            Live probe verification from <code className="font-mono text-cyan-300">/api/health</code>. Providers are marked operational only after passing a live check.
          </p>
        </div>

        <div className="flex items-center gap-3">
          {latencyMs !== null && !error && (
            <span className="text-xs font-mono tabular-nums text-slate-400">
              RTT: <span className="text-cyan-300">{latencyMs} ms</span>
            </span>
          )}
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadHealth(true)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 hover:border-cyan-500/50 text-xs text-slate-200 transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            {loading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RefreshCw className="w-3.5 h-3.5" />}
            Run Live Probe
          </button>
        </div>
      </div>

      {error ? (
        <div className="flex items-center gap-2.5 text-xs text-red-300 bg-red-950/30 border border-red-500/40 rounded-lg px-4 py-3">
          <ServerCrash className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      ) : loading && !health ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-20 bg-slate-800/40 rounded-lg animate-pulse" />
          ))}
        </div>
      ) : health ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {health.services.map((svc) => {
            const meta = statusStyle(svc.status);
            return (
              <div
                key={svc.name}
                className={`bg-[#070C18] border ${meta.borderColor} rounded-lg p-4 flex flex-col justify-between gap-2.5`}
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="text-sm font-semibold text-slate-100">{svc.name}</div>
                    <p className="text-xs text-slate-400 leading-relaxed">{svc.detail}</p>
                  </div>
                  <span className={`text-xs font-mono shrink-0 flex items-center gap-1 ${meta.textColor}`}>
                    {svc.status === 'operational' ? (
                      <CheckCircle2 className="w-3.5 h-3.5" />
                    ) : (
                      <Slash className="w-3.5 h-3.5" />
                    )}
                    {meta.label}
                  </span>
                </div>
                <div className="text-[11px] font-mono tabular-nums text-slate-500 border-t border-slate-800/70 pt-2 flex flex-wrap items-center gap-x-2 gap-y-1">
                  <span>{svc.verificationMethod || 'live_probe'}</span>
                  {typeof svc.latencyMs === 'number' && (
                    <>
                      <span>·</span>
                      <span>Probe {svc.latencyMs} ms</span>
                    </>
                  )}
                  {svc.lastSuccessfulCheck && (
                    <>
                      <span>·</span>
                      <span>Last OK {new Date(svc.lastSuccessfulCheck).toLocaleTimeString()}</span>
                    </>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      ) : null}
    </section>
  );
}

