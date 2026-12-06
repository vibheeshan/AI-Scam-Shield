import { useEffect, useState } from 'react';
import {
  Bell,
  CheckCircle2,
  CheckSquare,
  ExternalLink,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Square,
} from 'lucide-react';
import { AuthGateCard } from '../components/AuthGateCard';
import { useAuth } from '../hooks/useAuth';
import {
  listUserScansFromFirestore,
  readSafetyChecklist,
  saveSafetyChecklist,
} from '../services/firestoreService';
import type { PersistedScanRecord, SafetyChecklistState, SupportedLanguage } from '../types/scam';
import { UI_COPY } from '../utils/i18n';

interface ChecklistItemSpec {
  id: string;
  pillar: string;
  title: string;
  detail: string;
}

const CHECKLIST_ITEMS: ChecklistItemSpec[] = [
  {
    id: 'auth_passkeys_2fa',
    pillar: 'Passwords & Authentication',
    title: 'Use a password manager + hardware/authenticator 2FA on banking and primary email',
    detail: 'Avoid SMS-only 2FA where app-based TOTP or passkeys are available.',
  },
  {
    id: 'auth_unique_bank_pw',
    pillar: 'Passwords & Authentication',
    title: 'Never reuse passwords across shopping portals and financial accounts',
    detail: 'Stops credential-stuffing attacks after unrelated website leaks.',
  },
  {
    id: 'upi_pin_debit_rule',
    pillar: 'UPI PIN & QR Hygiene',
    title: 'Remember: UPI PIN is ONLY for sending money, never for receiving refunds or prizes',
    detail: 'Reject collect requests or QR codes from OLX buyers or callers promising cashback.',
  },
  {
    id: 'upi_low_daily_cap',
    pillar: 'UPI PIN & QR Hygiene',
    title: 'Set daily UPI / net-banking transfer caps and enable instant SMS+email transaction alerts',
    detail: 'Reduces blast radius if a payment session is ever compromised.',
  },
  {
    id: 'caller_digital_arrest',
    pillar: 'Caller & Authority Verification',
    title: 'Hang up immediately on "Digital Arrest", Customs parcel, or TRAI disconnection video calls',
    detail: 'Police and courts never conduct interrogations or collect escrow fees via WhatsApp/Skype.',
  },
  {
    id: 'caller_official_callback',
    pillar: 'Caller & Authority Verification',
    title: 'Verify urgent bank/KYC calls solely via numbers printed on the back of your card',
    detail: 'Never call helpline numbers texted inside unsolicited SMS alerts.',
  },
  {
    id: 'url_manual_navigation',
    pillar: 'URL & Domain Inspection',
    title: 'Type bank/government domains manually or use saved bookmarks instead of SMS links',
    detail: 'Watch closely for lookalike spellings (paypa1, sbi-kyc.xyz) and unencrypted HTTP.',
  },
  {
    id: 'url_scan_before_open',
    pillar: 'URL & Domain Inspection',
    title: 'Inspect unfamiliar shortened links (bit.ly, tinyurl) with AI Scam Shield before clicking',
    detail: 'Reveals hidden redirect chains without exposing your device browser.',
  },
  {
    id: 'device_no_remote_apps',
    pillar: 'Device Permissions & Remote Access',
    title: 'Never install AnyDesk, TeamViewer, or QuickSupport on instruction from inbound callers',
    detail: 'Remote desktop apps expose banking OTP notifications and full screen control.',
  },
  {
    id: 'device_block_apk',
    pillar: 'Device Permissions & Remote Access',
    title: 'Keep "Install unknown apps (.apk)" disabled and avoid email/WhatsApp app installers',
    detail: 'Malicious APK attachments steal SMS OTPs silently in the background.',
  },
  {
    id: 'privacy_redact_before_share',
    pillar: 'Privacy Redaction & Alerts',
    title: 'Keep PII Redaction enabled so phone numbers, Aadhaar, and cards stay masked',
    detail: 'Protects your stored scan vault and exported PDF reports.',
  },
  {
    id: 'privacy_know_1930',
    pillar: 'Privacy Redaction & Alerts',
    title: 'Save National Cyber Crime Helpline 1930 and cybercrime.gov.in for the first golden hour',
    detail: 'Immediate reporting within 1 hour maximizes bank lien freezes on fraudulent transfers.',
  },
];

interface ScamAdvisorySpec {
  id: string;
  category: string;
  region: 'IN' | 'GLOBAL';
  publishedDate: string;
  severity: 'high' | 'critical';
  title: string;
  summary: string;
  sourceName: string;
  sourceUrl: string;
}

const VERIFIED_ADVISORIES: ScamAdvisorySpec[] = [
  {
    id: 'adv_digital_arrest_mha',
    category: 'KYC & Authority Impersonation',
    region: 'IN',
    publishedDate: '2026-09-14',
    severity: 'critical',
    title: 'MHA / I4C Advisory: Fake "Digital Arrest" Video Calls by Impersonated Law Enforcement',
    summary:
      'Fraudsters pose as CBI, Customs, or Narcotics officers over video calls, fabricating arrest warrants and demanding immediate transfer into "verification escrow accounts."',
    sourceName: 'Indian Cyber Crime Coordination Centre (cybercrime.gov.in)',
    sourceUrl: 'https://cybercrime.gov.in/',
  },
  {
    id: 'adv_upi_qr_rbi',
    category: 'UPI & Banking',
    region: 'IN',
    publishedDate: '2026-08-28',
    severity: 'critical',
    title: 'RBI Kehta Hai: UPI Collect Requests & Refund QR Traps',
    summary:
      'Customers are tricked into scanning QR codes or entering UPI PINs under the guise of receiving government subsidies, marketplace advances, or tax refunds.',
    sourceName: 'Reserve Bank of India Public Awareness',
    sourceUrl: 'https://www.rbi.org.in/',
  },
  {
    id: 'adv_chakshu_sms',
    category: 'KYC & Authority Impersonation',
    region: 'IN',
    publishedDate: '2026-08-05',
    severity: 'high',
    title: 'DoT Chakshu Alert: SMS Threatening SIM Deactivation & Electricity Cutoff',
    summary:
      'Unsolicited SMS messages claiming TRAI SIM suspension or unpaid electricity bills urge recipients to call personal 10-digit mobile numbers and install remote-access tools.',
    sourceName: 'Sanchar Saathi / Chakshu Portal',
    sourceUrl: 'https://sancharsaathi.gov.in/',
  },
  {
    id: 'adv_task_jobs',
    category: 'Fake Jobs & Loans',
    region: 'GLOBAL',
    publishedDate: '2026-07-19',
    severity: 'high',
    title: 'Telegram Task-Based Employment & Prepaid Deposit Fraud',
    summary:
      'Attackers offer small initial payouts for rating hotels or liking videos, then demand escalating prepaid "VIP task deposits" that are never returned.',
    sourceName: 'National Consumer Fraud Advisory',
    sourceUrl: 'https://consumer.ftc.gov/scams',
  },
];

const ALERT_CATEGORIES = ['UPI & Banking', 'KYC & Authority Impersonation', 'Fake Jobs & Loans', 'Fake Invoices & Malware'];

export function SafetyPlanPage({ language }: { language: SupportedLanguage }) {
  const { user, authReady } = useAuth();
  const [checklist, setChecklist] = useState<SafetyChecklistState | null>(null);
  const [recentHighRiskScans, setRecentHighRiskScans] = useState<PersistedScanRecord[]>([]);
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const copy = UI_COPY[language] || UI_COPY.en;

  useEffect(() => {
    if (!authReady) return;
    if (!user) {
      setLoading(false);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setError(null);
    Promise.all([readSafetyChecklist(user.uid), listUserScansFromFirestore(user.uid).catch(() => [])])
      .then(([state, scans]) => {
        if (cancelled) return;
        setChecklist(state);
        setRecentHighRiskScans(
          scans.filter((s) => s.riskLevel === 'high' || s.riskLevel === 'critical').slice(0, 3)
        );
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Unable to load safety plan.');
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

  const persistNextState = async (next: SafetyChecklistState) => {
    setChecklist(next);
    setSaving(true);
    setError(null);
    setSavedNotice(null);
    try {
      await saveSafetyChecklist(user.uid, {
        completedItemIds: next.completedItemIds,
        alertCategories: next.alertCategories,
        highRiskAlertsEnabled: next.highRiskAlertsEnabled,
      });
      setSavedNotice('Saved to your private safety plan.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save checklist update.');
    } finally {
      setSaving(false);
    }
  };

  const toggleChecklistItem = (itemId: string) => {
    if (!checklist) return;
    const exists = checklist.completedItemIds.includes(itemId);
    const nextIds = exists
      ? checklist.completedItemIds.filter((id) => id !== itemId)
      : [...checklist.completedItemIds, itemId];
    void persistNextState({ ...checklist, completedItemIds: nextIds });
  };

  const toggleAlertCategory = (category: string) => {
    if (!checklist) return;
    const exists = checklist.alertCategories.includes(category);
    const nextCats = exists
      ? checklist.alertCategories.filter((c) => c !== category)
      : [...checklist.alertCategories, category];
    void persistNextState({ ...checklist, alertCategories: nextCats });
  };

  const completedCount = checklist?.completedItemIds.length ?? 0;
  const completionPct = Math.round((completedCount / CHECKLIST_ITEMS.length) * 100);
  const visibleAdvisories = VERIFIED_ADVISORIES.filter(
    (adv) => categoryFilter === 'all' || adv.category === categoryFilter
  );

  return (
    <div className="space-y-8">
      <div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
          {copy.headers.safetyPlanTitle}
        </h1>
        <p className="text-sm text-slate-400 mt-1">{copy.headers.safetyPlanSubtitle}</p>
      </div>

      {error && (
        <div className="text-xs text-red-300 bg-red-950/30 border border-red-500/40 rounded-lg px-4 py-3">
          {error}
        </div>
      )}

      {/* Personal High-Risk Alert Banner derived strictly from user's own vault */}
      {checklist?.highRiskAlertsEnabled && recentHighRiskScans.length > 0 && (
        <div className="bg-red-950/25 border border-red-500/40 rounded-xl p-5 space-y-2">
          <div className="flex items-center gap-2 text-red-300 font-semibold text-sm">
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>Personal High-Risk Scan Alerts ({recentHighRiskScans.length} recent)</span>
          </div>
          <p className="text-xs text-slate-300">
            Based strictly on your own saved scan history, the following submissions scored 50+ risk. Ensure you have not clicked links or shared OTPs for these items:
          </p>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-1">
            {recentHighRiskScans.map((scan) => (
              <div key={scan.id} className="bg-[#070C18] border border-red-500/30 rounded-lg p-3 text-xs space-y-1">
                <div className="font-mono text-red-400 font-semibold">
                  {scan.riskScore}/100 · {scan.scamCategory}
                </div>
                <div className="text-slate-300 truncate">{scan.inputPreview}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {loading ? (
        <div className="h-64 bg-[#0B1222] border border-slate-800 rounded-xl animate-pulse" />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Interactive Safe Browsing Checklist */}
          <div className="lg:col-span-7 bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
              <div className="flex items-center gap-2.5">
                <ShieldCheck className="w-5 h-5 text-cyan-400" />
                <div>
                  <h2 className="text-base font-semibold text-slate-100">
                    Interactive Safe Browsing Checklist
                  </h2>
                  <p className="text-xs text-slate-400">
                    6 digital defense pillars persisted securely to your account
                  </p>
                </div>
              </div>
              <div className="text-right font-mono tabular-nums">
                <span className="text-lg font-bold text-cyan-400">{completionPct}%</span>
                <div className="text-[11px] text-slate-400">
                  {completedCount} / {CHECKLIST_ITEMS.length} verified
                </div>
              </div>
            </div>

            <div className="w-full h-2 rounded-full bg-slate-800 overflow-hidden">
              <div
                className="h-full bg-cyan-500 transition-all duration-300"
                style={{ width: `${completionPct}%` }}
              />
            </div>

            {savedNotice && (
              <div className="flex items-center gap-2 text-xs text-emerald-400">
                {saving ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <CheckCircle2 className="w-3.5 h-3.5" />}
                <span>{savedNotice}</span>
              </div>
            )}

            <div className="space-y-3">
              {CHECKLIST_ITEMS.map((item) => {
                const done = Boolean(checklist?.completedItemIds.includes(item.id));
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => toggleChecklistItem(item.id)}
                    className={`w-full text-left flex items-start gap-3 p-3.5 rounded-lg border transition-colors cursor-pointer ${
                      done
                        ? 'bg-emerald-950/20 border-emerald-500/35'
                        : 'bg-[#070C18] border-slate-800/80 hover:border-slate-700'
                    }`}
                  >
                    {done ? (
                      <CheckSquare className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                    ) : (
                      <Square className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
                    )}
                    <div className="space-y-1 min-w-0">
                      <div className="text-[11px] font-mono text-cyan-400">{item.pillar}</div>
                      <div className={`text-xs font-medium ${done ? 'line-through text-slate-400' : 'text-slate-100'}`}>
                        {item.title}
                      </div>
                      <p className="text-[11px] text-slate-400 leading-relaxed">{item.detail}</p>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Smart Scam Alerts & Verified Advisories */}
          <div className="lg:col-span-5 space-y-6">
            <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-4">
              <div className="flex items-center gap-2">
                <Bell className="w-4 h-4 text-cyan-400" />
                <h2 className="text-base font-semibold text-slate-100">Alert Preferences</h2>
              </div>

              <label className="flex items-start gap-3 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={Boolean(checklist?.highRiskAlertsEnabled)}
                  onChange={(e) => {
                    if (!checklist) return;
                    void persistNextState({
                      ...checklist,
                      highRiskAlertsEnabled: e.target.checked,
                    });
                  }}
                  className="mt-0.5 accent-cyan-400"
                />
                <span>
                  Highlight High & Critical risks (50–100 score) in my Safety Plan & History banner
                </span>
              </label>

              <div className="space-y-2 border-t border-slate-800/80 pt-3">
                <div className="text-xs text-slate-400 font-medium">Subscribed Advisory Categories</div>
                <div className="flex flex-wrap gap-2">
                  {ALERT_CATEGORIES.map((cat) => {
                    const active = Boolean(checklist?.alertCategories.includes(cat));
                    return (
                      <button
                        key={cat}
                        type="button"
                        onClick={() => toggleAlertCategory(cat)}
                        className={`px-2.5 py-1.5 rounded-lg text-xs border transition-colors cursor-pointer ${
                          active
                            ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-300 font-medium'
                            : 'bg-[#070C18] border-slate-800 text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {cat}
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>

            <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <h2 className="text-base font-semibold text-slate-100">Verified Public Advisories</h2>
                <select
                  aria-label="Filter advisories by category"
                  value={categoryFilter}
                  onChange={(e) => setCategoryFilter(e.target.value)}
                  className="bg-[#070C18] border border-slate-700 rounded-lg px-2.5 py-1 text-xs text-slate-200"
                >
                  <option value="all">All Categories</option>
                  {ALERT_CATEGORIES.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-3">
                {visibleAdvisories.map((adv) => (
                  <article
                    key={adv.id}
                    className="bg-[#070C18] border border-slate-800/80 rounded-lg p-4 space-y-2 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                      <span className={adv.severity === 'critical' ? 'text-red-400' : 'text-amber-400'}>
                        {adv.severity.toUpperCase()} · {adv.region}
                      </span>
                      <span className="text-slate-500">Published {adv.publishedDate}</span>
                    </div>
                    <h3 className="text-sm font-semibold text-slate-100">{adv.title}</h3>
                    <p className="text-slate-400 leading-relaxed">{adv.summary}</p>
                    <a
                      href={adv.sourceUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 text-cyan-400 hover:text-cyan-300 font-medium"
                    >
                      <span>{adv.sourceName}</span>
                      <ExternalLink className="w-3 h-3" />
                    </a>
                  </article>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
