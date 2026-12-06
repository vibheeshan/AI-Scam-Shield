import { useEffect, useState } from 'react';
import { CheckCircle2, Loader2, Save, Trash2 } from 'lucide-react';
import { AuthGateCard } from '../components/AuthGateCard';
import { useAccessibility } from '../hooks/useAccessibility';
import { useAuth } from '../hooks/useAuth';
import { clearAllUserScans } from '../services/firestoreService';
import type { RegionCode, SupportedLanguage } from '../types/scam';

export function SettingsProfilePage({
  language,
  onLanguageChange,
}: {
  language: SupportedLanguage;
  onLanguageChange: (lang: SupportedLanguage) => void;
}) {
  const { user, settings, updateSettings, isDemoSession } = useAuth();
  const { a11y, setLargeText, setHighContrast, setSimplifiedMode } = useAccessibility();
  const [region, setRegion] = useState<RegionCode>(settings.region);
  const [preferredLanguage, setPreferredLanguage] = useState<SupportedLanguage>(settings.preferredLanguage);
  const [retentionDays, setRetentionDays] = useState<number>(settings.dataRetentionDays);
  const [autoRedact, setAutoRedact] = useState<boolean>(settings.autoRedactSensitive);
  const [externalReputation, setExternalReputation] = useState<boolean>(settings.externalReputationEnabled);
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [clearNotice, setClearNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setRegion(settings.region);
    setPreferredLanguage(settings.preferredLanguage);
    setRetentionDays(settings.dataRetentionDays);
    setAutoRedact(settings.autoRedactSensitive);
    setExternalReputation(settings.externalReputationEnabled);
  }, [settings]);

  if (!user) {
    return <AuthGateCard language={language} />;
  }

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setSavedNotice(false);
    setError(null);
    try {
      await updateSettings({
        preferredLanguage,
        region,
        dataRetentionDays: retentionDays,
        autoRedactSensitive: autoRedact,
        externalReputationEnabled: externalReputation,
      });
      onLanguageChange(preferredLanguage);
      setSavedNotice(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save settings.');
    } finally {
      setSaving(false);
    }
  };

  const handlePurgeScans = async () => {
    setClearing(true);
    setClearNotice(null);
    setError(null);
    try {
      const removed = await clearAllUserScans(user.uid);
      setClearNotice(`Deleted ${removed} saved scan record(s) from your vault.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete scan history.');
    } finally {
      setClearing(false);
    }
  };

  return (
    <div className="space-y-8 max-w-4xl">
      <div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
          Settings & Privacy Profile
        </h1>
        <p className="text-sm text-slate-400 mt-1">
          Configure analysis language, regional reporting defaults, sensitive token redaction, and data retention.
        </p>
      </div>

      {/* Profile Header */}
      <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 flex items-center gap-4">
        <img
          src={user.photoURL || '/src/assets/images/security_analyst_badge_1796536909757.jpg'}
          alt={user.displayName || 'User profile'}
          referrerPolicy="no-referrer"
          className="w-14 h-14 rounded-full object-cover border border-slate-700"
        />
        <div>
          <div className="text-base font-semibold text-slate-100">
            {user.displayName || 'Security Analyst'}
          </div>
          <div className="text-xs font-mono text-slate-400">{user.email}</div>
          <div className="text-xs text-slate-500 mt-1">
            {isDemoSession ? 'Offline Demo Sandbox' : 'Verified Google Account'} · UID {user.uid.slice(0, 12)}...
          </div>
        </div>
      </div>

      {/* Preferences Form */}
      <form onSubmit={handleSave} className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-6">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-5">
          <div className="space-y-1.5">
            <label htmlFor="pref-lang" className="block text-xs font-medium text-slate-300">
              Analysis & Assistant Language
            </label>
            <select
              id="pref-lang"
              value={preferredLanguage}
              onChange={(e) => setPreferredLanguage(e.target.value as SupportedLanguage)}
              className="w-full bg-[#070C18] border border-slate-800 rounded-lg px-3.5 py-2.5 text-sm text-slate-100"
            >
              <option value="en">English</option>
              <option value="hi">Hindi (हिन्दी)</option>
              <option value="ta">Tamil (தமிழ்)</option>
            </select>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="pref-region" className="block text-xs font-medium text-slate-300">
              Reporting Guidance Region
            </label>
            <select
              id="pref-region"
              value={region}
              onChange={(e) => setRegion(e.target.value as RegionCode)}
              className="w-full bg-[#070C18] border border-slate-800 rounded-lg px-3.5 py-2.5 text-sm text-slate-100"
            >
              <option value="IN">India (Helpline 1930 / cybercrime.gov.in)</option>
              <option value="US">United States (IC3 / FTC)</option>
              <option value="UK">United Kingdom (159 / Action Fraud)</option>
              <option value="EU">European Union</option>
              <option value="GLOBAL">Global</option>
            </select>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="pref-retention" className="block text-xs font-medium text-slate-300">
              Scan Retention Policy (7–365 days)
            </label>
            <input
              id="pref-retention"
              type="number"
              min={7}
              max={365}
              value={retentionDays}
              onChange={(e) => setRetentionDays(Number(e.target.value))}
              className="w-full bg-[#070C18] border border-slate-800 rounded-lg px-3.5 py-2.5 text-sm font-mono text-slate-100"
            />
            <p className="text-[11px] text-slate-500">
              Scans older than {retentionDays} days are purged automatically at session start when you open the workspace.
            </p>
          </div>
        </div>

        <div className="space-y-3 border-t border-slate-800/80 pt-5">
          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={autoRedact}
              onChange={(e) => setAutoRedact(e.target.checked)}
              className="mt-1 accent-cyan-500"
            />
            <div>
              <div className="text-sm font-medium text-slate-200">
                Auto-redact OTPs, card numbers, and sensitive emails before saving
              </div>
              <div className="text-xs text-slate-400">
                Recommended: replaces sensitive digits with [REDACTED] in stored scan previews.
              </div>
            </div>
          </label>

          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={externalReputation}
              onChange={(e) => setExternalReputation(e.target.checked)}
              className="mt-1 accent-cyan-500"
            />
            <div>
              <div className="text-sm font-medium text-slate-200">
                Enable server-side external URL reputation lookups (when configured)
              </div>
              <div className="text-xs text-slate-400">
                Queries Google Safe Browsing and VirusTotal APIs on the server when environment keys are configured.
              </div>
            </div>
          </label>
        </div>

        {error && (
          <div className="text-xs text-red-300 bg-red-950/30 border border-red-500/40 rounded-lg px-4 py-3">
            {error}
          </div>
        )}
        {savedNotice && (
          <div className="text-xs text-emerald-300 bg-emerald-950/30 border border-emerald-500/40 rounded-lg px-4 py-3 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4" />
            Preferences saved to your account.
          </div>
        )}

        <button
          type="submit"
          disabled={saving}
          className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-semibold text-sm transition-colors cursor-pointer"
        >
          {saving ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}
          Save Settings
        </button>
      </form>

      {/* Accessibility & Simplified Reading Mode */}
      <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-4">
        <div className="space-y-1">
          <h2 className="text-base font-semibold text-slate-100">Accessibility & Simplified Mode</h2>
          <p className="text-xs text-slate-400">
            Tailor font sizing, contrast ratios, and plain-language scan explanations for comfortable reading.
          </p>
        </div>
        <div className="space-y-3">
          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={a11y.largeText}
              onChange={(e) => setLargeText(e.target.checked)}
              className="mt-1 accent-cyan-500"
            />
            <div>
              <div className="text-sm font-medium text-slate-200">Large Text Mode (+12.5% base scale)</div>
              <div className="text-xs text-slate-400">Scales interface typography for easier reading across screens.</div>
            </div>
          </label>
          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={a11y.highContrast}
              onChange={(e) => setHighContrast(e.target.checked)}
              className="mt-1 accent-cyan-500"
            />
            <div>
              <div className="text-sm font-medium text-slate-200">High Contrast Theme & Strong Focus Borders</div>
              <div className="text-xs text-slate-400">Enhances surface boundaries, text luminance, and keyboard focus outlines.</div>
            </div>
          </label>
          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={a11y.simplifiedMode}
              onChange={(e) => setSimplifiedMode(e.target.checked)}
              className="mt-1 accent-cyan-500"
            />
            <div>
              <div className="text-sm font-medium text-slate-200">Simplified Easy-Read Explanations</div>
              <div className="text-xs text-slate-400">Shows an upfront plain-language summary and top 3 steps above detailed technical telemetry.</div>
            </div>
          </label>
        </div>
      </div>

      {/* Privacy & Data Deletion */}
      <div className="bg-[#0B1222] border border-red-500/30 rounded-xl p-6 space-y-4">
        <div className="space-y-1">
          <h2 className="text-base font-semibold text-slate-100">Data Deletion Controls</h2>
          <p className="text-xs text-slate-400">
            Permanently remove all saved scans, indicators, and checklist items stored under your account.
          </p>
        </div>
        {clearNotice && (
          <div className="text-xs text-emerald-300 bg-emerald-950/30 border border-emerald-500/40 rounded-lg px-4 py-2.5">
            {clearNotice}
          </div>
        )}
        <button
          type="button"
          disabled={clearing}
          onClick={() => void handlePurgeScans()}
          className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg border border-red-500/40 hover:bg-red-950/40 text-red-300 text-xs font-semibold transition-colors cursor-pointer"
        >
          {clearing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Trash2 className="w-3.5 h-3.5" />}
          Delete All Scan History
        </button>
      </div>
    </div>
  );
}
