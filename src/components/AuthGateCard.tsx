import { FlaskConical, Lock, LogIn, ShieldCheck } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { UI_COPY } from '../utils/i18n';
import type { SupportedLanguage } from '../types/scam';

export function AuthGateCard({
  title = 'Sign in to access your Security Workspace',
  description = 'Authenticate with Google so your scans, indicators, action checklists, and safety assistant conversations remain private and encrypted to your account.',
  language = 'en',
}: {
  title?: string;
  description?: string;
  language?: SupportedLanguage;
}) {
  const { signInWithGoogle, signingIn, authError, demoModeAvailable, enterDemoSession } = useAuth();
  const copy = UI_COPY[language] || UI_COPY.en;

  return (
    <div className="max-w-xl mx-auto my-8 bg-[#0B1222] border border-slate-800 rounded-xl p-8 space-y-6">
      <div className="flex items-start gap-4">
        <div className="w-11 h-11 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center shrink-0">
          <Lock className="w-5 h-5 text-cyan-400" />
        </div>
        <div className="space-y-1.5">
          <h2 className="text-xl font-semibold text-slate-100">{title}</h2>
          <p className="text-sm text-slate-400 leading-relaxed">{description}</p>
        </div>
      </div>

      <div className="border-t border-slate-800/80 pt-5 space-y-3 text-xs text-slate-400">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>Per-user database isolation with verified account ownership checks</span>
        </div>
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>Automatic redaction of OTPs, PINs, and card numbers before storage</span>
        </div>
      </div>

      {authError && (
        <div className="text-xs text-red-400 bg-red-950/30 border border-red-500/30 rounded-lg px-3 py-2">
          {authError}
        </div>
      )}

      <div className="space-y-2.5">
        <button
          type="button"
          disabled={signingIn}
          onClick={() => void signInWithGoogle()}
          className="w-full inline-flex items-center justify-center gap-2.5 px-5 py-3 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-semibold text-sm transition-colors cursor-pointer"
        >
          <LogIn className="w-4 h-4" />
          {signingIn ? 'Connecting...' : copy.signInGoogle}
        </button>

        {demoModeAvailable && enterDemoSession && (
          <button
            type="button"
            onClick={() => enterDemoSession()}
            className="w-full inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg border border-amber-500/40 bg-amber-500/10 hover:bg-amber-500/20 text-amber-200 font-medium text-xs transition-colors cursor-pointer"
          >
            <FlaskConical className="w-3.5 h-3.5" />
            Enter Offline Demo Mode (Sandboxed Evaluation)
          </button>
        )}
      </div>
    </div>
  );
}
