import { useCallback, useEffect, useState } from 'react';
import { Loader2, RefreshCw, ShieldAlert } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { fetchAuditLogsApi } from '../services/apiClient';
import type { SecurityAuditEvent, SecurityAuditEventType } from '../types/scam';

const EVENT_FILTERS: Array<{ id: 'all' | SecurityAuditEventType; label: string }> = [
  { id: 'all', label: 'All Events' },
  { id: 'auth_failure', label: 'Auth Failures' },
  { id: 'developer_access_denied', label: 'RBAC Denied' },
  { id: 'ssrf_blocked', label: 'SSRF Blocks' },
  { id: 'scan_failure', label: 'Scan Failures' },
  { id: 'rate_limit_blocked', label: 'Rate Limits' },
  { id: 'health_probe', label: 'Health Probes' },
];

export function SecurityAuditLogPanel() {
  const { user, getIdToken } = useAuth();
  const [logs, setLogs] = useState<SecurityAuditEvent[]>([]);
  const [filter, setFilter] = useState<'all' | SecurityAuditEventType>('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadLogs = useCallback(async () => {
    if (!user) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const token = await getIdToken();
      const res = await fetchAuditLogsApi(token, 75);
      setLogs(res.logs);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load security audit logs.');
    } finally {
      setLoading(false);
    }
  }, [getIdToken, user]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  const filtered = filter === 'all' ? logs : logs.filter((l) => l.eventType === filter);

  return (
    <section
      aria-label="Security Audit Log"
      className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5"
    >
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 text-base font-semibold text-slate-100">
            <ShieldAlert className="w-4 h-4 text-cyan-400" />
            Security & Operational Audit Log
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Sanitized audit trail from <code className="font-mono text-cyan-300">/api/developer/audit-logs</code>. Secrets, tokens, and raw user inputs are never recorded.
          </p>
        </div>
        <button
          type="button"
          disabled={loading}
          onClick={() => void loadLogs()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 hover:border-cyan-500/50 text-xs text-slate-200 transition-colors cursor-pointer whitespace-nowrap shrink-0 self-start"
        >
          {loading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RefreshCw className="w-3.5 h-3.5" />}
          Refresh Logs
        </button>
      </div>

      <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter security audit events">
        {EVENT_FILTERS.map((f) => (
          <button
            key={f.id}
            type="button"
            onClick={() => setFilter(f.id)}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
              filter === f.id
                ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
                : 'bg-[#070C18] text-slate-400 border border-slate-800 hover:text-slate-200'
            }`}
          >
            {f.label}
          </button>
        ))}
      </div>

      {error ? (
        <div className="text-xs text-red-300 bg-red-950/30 border border-red-500/40 rounded-lg px-4 py-3">
          {error}
        </div>
      ) : loading && logs.length === 0 ? (
        <div className="h-28 bg-slate-800/40 rounded-lg animate-pulse" />
      ) : filtered.length === 0 ? (
        <div className="bg-[#070C18] border border-slate-800 rounded-lg p-5 text-xs text-slate-400">
          No recorded audit events match the selected filter.
        </div>
      ) : (
        <div className="overflow-x-auto bg-[#070C18] border border-slate-800 rounded-lg">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2.5 px-3 font-medium">Timestamp</th>
                <th className="py-2.5 px-3 font-medium">Event</th>
                <th className="py-2.5 px-3 font-medium">Route</th>
                <th className="py-2.5 px-3 font-medium">Actor</th>
                <th className="py-2.5 px-3 font-medium">Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 font-mono">
              {filtered.map((evt) => {
                const sevColor =
                  evt.severity === 'critical'
                    ? 'text-red-400'
                    : evt.severity === 'warning'
                      ? 'text-amber-400'
                      : 'text-emerald-400';
                return (
                  <tr key={evt.id}>
                    <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap tabular-nums">
                      {new Date(evt.timestamp).toLocaleTimeString()}
                    </td>
                    <td className={`py-2.5 px-3 whitespace-nowrap ${sevColor}`}>
                      {evt.eventType} ({evt.statusCode})
                    </td>
                    <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">{evt.route}</td>
                    <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap">{evt.actorSummary}</td>
                    <td className="py-2.5 px-3 text-slate-300 font-sans max-w-md">{evt.detail}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
