import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Copy,
  Loader2,
  Plus,
  ShieldCheck,
  Trash2,
  Users,
} from 'lucide-react';
import { AuthGateCard } from '../components/AuthGateCard';
import { useAuth } from '../hooks/useAuth';
import {
  deleteFamilyProfile,
  listFamilyProfiles,
  saveFamilyProfile,
} from '../services/firestoreService';
import type { FamilyMemberRole, FamilySafetyProfileRecord, SupportedLanguage } from '../types/scam';
import { UI_COPY } from '../utils/i18n';

const FAMILY_GOLDEN_CARD = [
  'FAMILY DIGITAL SAFETY CARD (Share & Print)',
  '1. Hang up on "Digital Arrest", Customs, CBI, or TRAI calls — real police NEVER interrogate or take bail via video call.',
  '2. NEVER share a 6-digit OTP or enter your UPI PIN to "receive" a refund, cashback, or buyer payment.',
  '3. NEVER install AnyDesk / TeamViewer / QuickSupport when asked by an unknown caller.',
  '4. Always verify bank or relative emergencies by calling back on a saved trusted phone number.',
  '5. India Cybercrime Emergency: Call 1930 immediately or report at https://cybercrime.gov.in.',
].join('\n');

const ROLE_MODULES: Record<FamilyMemberRole, string[]> = {
  senior: [
    'Practiced hanging up on Fake Police / Digital Arrest calls',
    'Saved bank branch & family callback numbers in favorites',
    'Understands UPI PIN is strictly for paying, never receiving',
  ],
  teen: [
    'Knows fake internship / task-job deposit red flags',
    'Enabled 2FA on gaming, social, and campus email accounts',
    'Never downloads third-party .apk files from Telegram/Discord',
  ],
  parent: [
    'Configured daily UPI transfer cap & instant SMS alerts',
    'Knows to check URLs before school-fee or utility payments',
    'Practiced caller verification before sharing OTPs',
  ],
  dependent: [
    'Configured simplified reading mode and family contact shortcut',
    'Knows never to tap unknown shortened SMS links',
    'Verified helpline 1930 is stored in contacts',
  ],
};

export function FamilySafetyPage({ language }: { language: SupportedLanguage }) {
  const { user, authReady } = useAuth();
  const [profiles, setProfiles] = useState<FamilySafetyProfileRecord[]>([]);
  const [memberAlias, setMemberAlias] = useState('');
  const [roleLabel, setRoleLabel] = useState<FamilyMemberRole>('senior');
  const [consentConfirmed, setConsentConfirmed] = useState(false);
  const [notes, setNotes] = useState('');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [copiedCard, setCopiedCard] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const copy = UI_COPY[language] || UI_COPY.en;

  useEffect(() => {
    if (!authReady) return;
    if (!user) {
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    listFamilyProfiles(user.uid)
      .then((items) => {
        if (!cancelled) setProfiles(items);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Unable to load family profiles.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [authReady, user]);

  if (!user) {
    return <AuthGateCard language={language} />;
  }

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!memberAlias.trim()) {
      setError('Please enter a family member nickname or alias.');
      return;
    }
    if (!consentConfirmed) {
      setError('Please confirm consent before saving a family safety profile.');
      return;
    }

    setSaving(true);
    setError(null);
    try {
      const created = await saveFamilyProfile(user.uid, {
        memberAlias: memberAlias.trim(),
        roleLabel,
        consentConfirmed: true,
        completedModulesCount: 0,
        notes: notes.trim() || undefined,
      });
      setProfiles((prev) => [created, ...prev]);
      setMemberAlias('');
      setNotes('');
      setConsentConfirmed(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create family profile.');
    } finally {
      setSaving(false);
    }
  };

  const handleIncrementProgress = async (profile: FamilySafetyProfileRecord) => {
    const maxModules = ROLE_MODULES[profile.roleLabel].length;
    const nextCount = profile.completedModulesCount >= maxModules ? 0 : profile.completedModulesCount + 1;
    try {
      const updated = await saveFamilyProfile(user.uid, {
        id: profile.id,
        memberAlias: profile.memberAlias,
        roleLabel: profile.roleLabel,
        consentConfirmed: true,
        completedModulesCount: nextCount,
        notes: profile.notes,
      });
      setProfiles((prev) => prev.map((p) => (p.id === profile.id ? updated : p)));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update module count.');
    }
  };

  const handleDelete = async (profileId: string) => {
    try {
      await deleteFamilyProfile(user.uid, profileId);
      setProfiles((prev) => prev.filter((p) => p.id !== profileId));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete family profile.');
    }
  };

  const handleCopyCard = async () => {
    try {
      await navigator.clipboard.writeText(FAMILY_GOLDEN_CARD);
      setCopiedCard(true);
      setTimeout(() => setCopiedCard(false), 2500);
    } catch {
      setError('Clipboard access unavailable in this browser context.');
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
          {copy.headers.familyTitle}
        </h1>
        <p className="text-sm text-slate-400 mt-1">{copy.headers.familySubtitle}</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Consent-Based Profile Creation & Safety Card */}
        <div className="lg:col-span-5 space-y-6">
          <form
            onSubmit={handleCreate}
            className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-4"
          >
            <div className="flex items-center gap-2 text-slate-100 font-semibold text-base">
              <Users className="w-4 h-4 text-cyan-400" />
              Add Family Safety Checklist Card
            </div>
            <p className="text-xs text-slate-400">
              All records stay strictly isolated under your account — no external person’s private scans or messages are ever monitored.
            </p>

            <div className="space-y-1.5">
              <label htmlFor="family-alias" className="block text-xs font-medium text-slate-300">
                Member Nickname / Alias
              </label>
              <input
                id="family-alias"
                type="text"
                value={memberAlias}
                onChange={(e) => setMemberAlias(e.target.value)}
                maxLength={80}
                placeholder="e.g., Dad, Grandma, Younger Sister"
                className="w-full bg-[#070C18] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded-lg px-3.5 py-2 text-sm text-slate-100"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="family-role" className="block text-xs font-medium text-slate-300">
                Safety Curriculum Focus
              </label>
              <select
                id="family-role"
                value={roleLabel}
                onChange={(e) => setRoleLabel(e.target.value as FamilyMemberRole)}
                className="w-full bg-[#070C18] border border-slate-800 rounded-lg px-3.5 py-2 text-sm text-slate-100"
              >
                <option value="senior">Senior Citizen (Call & Banking Protection)</option>
                <option value="teen">Teen / Student (Jobs, Gaming & Social)</option>
                <option value="parent">Parent (UPI Limits & Bill Links)</option>
                <option value="dependent">Dependent (Simplified Contacts & Alerts)</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="family-notes" className="block text-xs font-medium text-slate-300">
                Safety Reminder Notes (optional)
              </label>
              <input
                id="family-notes"
                type="text"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                maxLength={300}
                placeholder="e.g., Reviewed 1930 helpline on Sunday"
                className="w-full bg-[#070C18] border border-slate-800 rounded-lg px-3.5 py-2 text-sm text-slate-100"
              />
            </div>

            <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer pt-1">
              <input
                type="checkbox"
                checked={consentConfirmed}
                onChange={(e) => setConsentConfirmed(e.target.checked)}
                className="mt-0.5 accent-cyan-400"
              />
              <span>
                I confirm consent to track shared scam-awareness coaching modules for this family member without storing their private credentials.
              </span>
            </label>

            {error && (
              <div className="text-xs text-red-300 bg-red-950/30 border border-red-500/40 rounded-lg px-3 py-2">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={saving}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-semibold text-sm transition-colors cursor-pointer"
            >
              {saving ? <Loader2 className="w-4 h-4 animate-spin" /> : <Plus className="w-4 h-4" />}
              Create Family Card
            </button>
          </form>

          {/* Printable / Copyable Golden Rules Card */}
          <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                Quick-Share Family Golden Card
              </div>
              <button
                type="button"
                onClick={() => void handleCopyCard()}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#070C18] border border-slate-700 hover:border-cyan-500/50 text-xs text-cyan-300 cursor-pointer"
              >
                {copiedCard ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                {copiedCard ? 'Copied' : 'Copy Card'}
              </button>
            </div>
            <pre className="text-[11px] font-mono text-slate-300 bg-[#070C18] border border-slate-800 rounded-lg p-3 whitespace-pre-wrap leading-relaxed">
              {FAMILY_GOLDEN_CARD}
            </pre>
          </div>
        </div>

        {/* Active Family Member Cards */}
        <div className="lg:col-span-7 bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-4">
          <h2 className="text-base font-semibold text-slate-100">
            Family Readiness Profiles ({profiles.length})
          </h2>

          {loading ? (
            <div className="h-40 bg-slate-800/40 rounded-lg animate-pulse" />
          ) : profiles.length === 0 ? (
            <div className="bg-[#070C18] border border-slate-800 rounded-lg p-8 text-center text-xs text-slate-400 space-y-1">
              <div className="font-medium text-slate-200">No family safety cards created yet</div>
              <p>
                Add a senior parent or teen profile on the left to track which digital safety habits you have practiced together.
              </p>
            </div>
          ) : (
            <div className="space-y-4">
              {profiles.map((profile) => {
                const modules = ROLE_MODULES[profile.roleLabel];
                const pct = Math.round((profile.completedModulesCount / modules.length) * 100);
                return (
                  <div
                    key={profile.id}
                    className="bg-[#070C18] border border-slate-800 rounded-xl p-5 space-y-3"
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="text-base font-semibold text-slate-100">
                            {profile.memberAlias}
                          </span>
                          <span className="text-[11px] font-mono uppercase text-cyan-400">
                            {profile.roleLabel}
                          </span>
                        </div>
                        {profile.notes && (
                          <p className="text-xs text-slate-400 mt-1">{profile.notes}</p>
                        )}
                      </div>
                      <button
                        type="button"
                        onClick={() => void handleDelete(profile.id)}
                        aria-label={`Delete family profile ${profile.memberAlias}`}
                        className="p-2 rounded-lg text-slate-500 hover:text-red-400 hover:bg-red-950/30 cursor-pointer"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>

                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-xs font-mono">
                        <span className="text-slate-400">
                          Coaching Progress: {profile.completedModulesCount}/{modules.length} modules
                        </span>
                        <span className="text-emerald-400">{pct}%</span>
                      </div>
                      <div className="w-full h-1.5 rounded-full bg-slate-800 overflow-hidden">
                        <div className="h-full bg-emerald-500 transition-all" style={{ width: `${pct}%` }} />
                      </div>
                    </div>

                    <ul className="space-y-1 text-xs text-slate-300 pt-1">
                      {modules.map((mod, idx) => (
                        <li key={idx} className="flex items-center gap-2">
                          <CheckCircle2
                            className={`w-3.5 h-3.5 shrink-0 ${
                              idx < profile.completedModulesCount ? 'text-emerald-400' : 'text-slate-600'
                            }`}
                          />
                          <span>{mod}</span>
                        </li>
                      ))}
                    </ul>

                    <button
                      type="button"
                      onClick={() => void handleIncrementProgress(profile)}
                      className="px-3 py-1.5 rounded-lg bg-[#0B1222] border border-slate-700 hover:border-cyan-500/50 text-xs font-medium text-cyan-300 cursor-pointer"
                    >
                      {profile.completedModulesCount >= modules.length
                        ? 'Reset Coaching Progress'
                        : 'Mark Next Coaching Step Complete'}
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
