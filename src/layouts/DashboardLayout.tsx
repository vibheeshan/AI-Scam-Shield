import React, { useState } from 'react';
import {
  Activity,
  BookOpen,
  FileText,
  FlaskConical,
  History,
  Image as ImageIcon,
  LayoutDashboard,
  Link2,
  LogIn,
  LogOut,
  Mail,
  Menu,
  MessageSquare,
  MessageSquareWarning,
  PhoneCall,
  QrCode,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Users,
  X,
} from 'lucide-react';
import { useAccessibility } from '../hooks/useAccessibility';
import { useAuth } from '../hooks/useAuth';
import type { SupportedLanguage } from '../types/scam';
import { type PageId, UI_COPY } from '../utils/i18n';

const NAV_GROUPS: Array<{
  label: string;
  items: Array<{ id: PageId; icon: React.ComponentType<{ className?: string }> }>;
}> = [
  {
    label: 'Workspace',
    items: [
      { id: 'dashboard', icon: LayoutDashboard },
      { id: 'intelligence', icon: Activity },
      { id: 'history', icon: History },
    ],
  },
  {
    label: 'Scam Scanners',
    items: [
      { id: 'scan-message', icon: MessageSquareWarning },
      { id: 'scan-url', icon: Link2 },
      { id: 'scan-email', icon: Mail },
      { id: 'scan-screenshot', icon: ImageIcon },
      { id: 'scan-qr', icon: QrCode },
      { id: 'scan-document', icon: FileText },
      { id: 'scan-transcript', icon: PhoneCall },
    ],
  },
  {
    label: 'Guidance & Safety',
    items: [
      { id: 'assistant', icon: MessageSquare },
      { id: 'safety-plan', icon: ShieldCheck },
      { id: 'family-safety', icon: Users },
      { id: 'awareness', icon: BookOpen },
      { id: 'reporting', icon: ShieldAlert },
      { id: 'settings', icon: Settings },
    ],
  },
  {
    label: 'Developer Diagnostics',
    items: [
      { id: 'playground', icon: FlaskConical },
    ],
  },
];

export function DashboardLayout({
  activePage,
  onNavigate,
  language,
  onLanguageChange,
  children,
}: {
  activePage: PageId;
  onNavigate: (page: PageId) => void;
  language: SupportedLanguage;
  onLanguageChange: (lang: SupportedLanguage) => void;
  children: React.ReactNode;
}) {
  const { user, isDeveloper, signInWithGoogle, logout, signingIn, isDemoSession } = useAuth();
  const { a11y, setLargeText, setHighContrast, setSimplifiedMode } = useAccessibility();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const copy = UI_COPY[language] || UI_COPY.en;
  const visibleGroups = NAV_GROUPS.filter(
    (g) => g.label !== 'Developer Diagnostics' || Boolean(isDeveloper)
  );

  const handleNav = (page: PageId) => {
    onNavigate(page);
    setMobileMenuOpen(false);
  };

  return (
    <div className="min-h-screen bg-[#050914] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-[260px] lg:flex-col lg:fixed lg:inset-y-0 bg-[#070C18] border-r border-slate-800/80">
        <div className="h-16 px-5 flex items-center border-b border-slate-800/80">
          <button
            type="button"
            onClick={() => handleNav('landing')}
            className="flex items-center gap-2.5 text-left cursor-pointer group"
          >
            <Shield className="w-5 h-5 text-cyan-400 shrink-0" />
            <span className="font-display font-bold text-base tracking-tight text-slate-100 group-hover:text-cyan-300 transition-colors whitespace-nowrap">
              AI Scam Shield
            </span>
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-5 space-y-6" aria-label="Workspace Navigation">
          {visibleGroups.map((group) => (
            <div key={group.label} className="space-y-1">
              <div className="px-3 text-xs font-medium text-slate-500">{group.label}</div>
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = activePage === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleNav(item.id)}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors cursor-pointer whitespace-nowrap ${
                      active
                        ? 'bg-cyan-500/12 text-cyan-300 border border-cyan-500/30'
                        : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/40 border border-transparent'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span className="truncate">{copy.nav[item.id]}</span>
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="p-4 border-t border-slate-800/80">
          {user ? (
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2.5 min-w-0">
                <img
                  src={user.photoURL || '/src/assets/images/security_analyst_badge_1796536909757.jpg'}
                  alt={user.displayName || 'Analyst profile'}
                  referrerPolicy="no-referrer"
                  className="w-8 h-8 rounded-full object-cover border border-slate-700 shrink-0"
                />
                <div className="min-w-0">
                  <div className="text-xs font-medium text-slate-200 truncate">
                    {user.displayName || 'Security Analyst'}
                  </div>
                  <div className="text-xs text-slate-500 truncate">{user.email}</div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => void logout()}
                title="Sign out"
                aria-label="Sign out"
                className="p-2 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 transition-colors cursor-pointer shrink-0"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          ) : (
            <button
              type="button"
              disabled={signingIn}
              onClick={() => void signInWithGoogle()}
              className="w-full inline-flex items-center justify-center gap-2 px-3 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold transition-colors cursor-pointer"
            >
              <LogIn className="w-3.5 h-3.5" />
              {signingIn ? 'Signing in...' : copy.signInGoogle}
            </button>
          )}
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={() => setMobileMenuOpen(false)}
          />
          <div className="relative w-72 max-w-[82vw] bg-[#070C18] border-r border-slate-800 h-full flex flex-col z-10">
            <div className="h-16 px-5 flex items-center justify-between border-b border-slate-800">
              <button
                type="button"
                onClick={() => handleNav('landing')}
                className="flex items-center gap-2 font-display font-bold text-base text-slate-100"
              >
                <Shield className="w-5 h-5 text-cyan-400" />
                AI Scam Shield
              </button>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close menu"
                className="p-2 text-slate-400 hover:text-slate-100"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 overflow-y-auto p-3 space-y-5">
              {visibleGroups.map((group) => (
                <div key={group.label} className="space-y-1">
                  <div className="px-3 text-xs font-medium text-slate-500">{group.label}</div>
                  {group.items.map((item) => {
                    const Icon = item.icon;
                    const active = activePage === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => handleNav(item.id)}
                        className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                          active
                            ? 'bg-cyan-500/12 text-cyan-300 border border-cyan-500/30'
                            : 'text-slate-400 hover:text-slate-100'
                        }`}
                      >
                        <Icon className="w-4 h-4 shrink-0" />
                        <span>{copy.nav[item.id]}</span>
                      </button>
                    );
                  })}
                </div>
              ))}
            </nav>
          </div>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 lg:pl-[260px] flex flex-col min-w-0">
        <header className="h-16 px-4 sm:px-8 border-b border-slate-800/80 bg-[#050914]/95 backdrop-blur-sm sticky top-0 z-30 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden p-2 rounded-lg text-slate-300 hover:bg-slate-800"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-sm text-slate-400 truncate">
              <button
                type="button"
                onClick={() => handleNav('landing')}
                className="hover:text-slate-200 transition-colors cursor-pointer"
              >
                AI Scam Shield
              </button>
              <span className="mx-2 text-slate-600">/</span>
              <span className="text-slate-100 font-medium">{copy.nav[activePage]}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 sm:gap-3 shrink-0">
            {/* Accessibility Quick Controls */}
            <div
              role="group"
              aria-label="Accessibility Display Controls"
              className="hidden sm:flex items-center gap-1 p-1 bg-[#0B1222] border border-slate-800 rounded-lg"
            >
              <button
                type="button"
                aria-pressed={a11y.largeText}
                onClick={() => setLargeText(!a11y.largeText)}
                title="Toggle Large Text"
                className={`px-2 py-1 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  a11y.largeText
                    ? 'bg-cyan-500 text-slate-950 font-semibold'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                A+
              </button>
              <button
                type="button"
                aria-pressed={a11y.highContrast}
                onClick={() => setHighContrast(!a11y.highContrast)}
                title="Toggle High Contrast"
                className={`px-2 py-1 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  a11y.highContrast
                    ? 'bg-cyan-500 text-slate-950 font-semibold'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                Contrast
              </button>
              <button
                type="button"
                aria-pressed={a11y.simplifiedMode}
                onClick={() => setSimplifiedMode(!a11y.simplifiedMode)}
                title="Toggle Simplified Easy-Read Mode"
                className={`px-2 py-1 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  a11y.simplifiedMode
                    ? 'bg-cyan-500 text-slate-950 font-semibold'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                Easy-Read
              </button>
            </div>

            {/* Language Switcher Segmented Control */}
            <div
              role="group"
              aria-label="Select Analysis Language"
              className="flex items-center gap-1 p-1 bg-[#0B1222] border border-slate-800 rounded-lg"
            >
              {(['en', 'hi', 'ta'] as SupportedLanguage[]).map((lang) => (
                <button
                  key={lang}
                  type="button"
                  onClick={() => onLanguageChange(lang)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                    language === lang
                      ? 'bg-cyan-500 text-slate-950 font-semibold'
                      : 'text-slate-400 hover:text-slate-100'
                  }`}
                >
                  {lang === 'en' ? 'EN' : lang === 'hi' ? 'हिन्दी' : 'தமிழ்'}
                </button>
              ))}
            </div>
          </div>
        </header>

        <main className="flex-1 px-4 sm:px-8 py-6 max-w-7xl w-full mx-auto">
          {a11y.simplifiedMode && (
            <div className="mb-5 flex flex-wrap items-center justify-between gap-2 bg-cyan-950/30 border border-cyan-500/40 rounded-lg px-4 py-2.5 text-xs text-cyan-200">
              <span>
                <strong>Easy-Read Mode Active:</strong> Plain-language scan summaries and step-by-step safety guidance are prioritized.
              </span>
              <button
                type="button"
                onClick={() => setSimplifiedMode(false)}
                className="font-mono text-cyan-300 underline hover:text-cyan-100 cursor-pointer"
              >
                Standard View
              </button>
            </div>
          )}
          {isDemoSession && (
            <div className="mb-5 flex flex-wrap items-center justify-between gap-2 bg-amber-950/30 border border-amber-500/40 rounded-lg px-4 py-2.5 text-xs text-amber-200">
              <span>
                <strong>Offline Demo Mode active:</strong> running against deterministic rules, ML classifier, and browser sandbox storage. Results here are clearly labeled as offline estimates.
              </span>
              <button
                type="button"
                onClick={() => void logout()}
                className="font-mono text-amber-300 underline hover:text-amber-100 cursor-pointer"
              >
                Exit Demo
              </button>
            </div>
          )}
          {children}
        </main>
      </div>
    </div>
  );
}
