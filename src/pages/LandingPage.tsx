import { useState } from 'react';
import {
  ArrowRight,
  BookOpen,
  FileSearch,
  Globe,
  Image as ImageIcon,
  Layers,
  Lock,
  Mail,
  MessageSquare,
  MessageSquareWarning,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import type { PageId } from '../utils/i18n';

const EXAMPLE_WALKTHROUGH = [
  {
    id: 'kyc',
    label: 'Bank KYC SMS Example',
    text: 'URGENT: Your SBI account will be blocked today. Update PAN KYC within 2 hours at http://sbi-kyc-update.xyz/login and verify OTP.',
    highlights: ['URGENT', 'blocked today', 'within 2 hours', 'http://sbi-kyc-update.xyz/login', 'verify OTP'],
    indicators: [
      'Artificial Urgency ("within 2 hours")',
      'Suspension Threat ("blocked today")',
      'High-Abuse Lookalike Domain (.xyz)',
      'OTP Harvesting Request ("verify OTP")',
    ],
  },
  {
    id: 'job',
    label: 'Fake Internship Example',
    text: 'Congratulations! Shortlisted for Google India Remote Intern. Earn Rs 4,500 daily. Pay Rs 1,999 refundable laptop verification fee to hr.recruiter@gmail.com.',
    highlights: ['Earn Rs 4,500 daily', 'Pay Rs 1,999 refundable laptop verification fee', 'hr.recruiter@gmail.com'],
    indicators: [
      'Upfront Registration / Deposit Fee ("Pay Rs 1,999")',
      'Sender Domain Mismatch (claims corporate HR from @gmail.com)',
      'Unrealistic Daily Payout ("Earn Rs 4,500 daily")',
    ],
  },
];

export function LandingPage({
  onNavigate,
}: {
  onNavigate: (page: PageId) => void;
}) {
  const [selectedExample, setSelectedExample] = useState(0);
  const [heroImgFailed, setHeroImgFailed] = useState(false);
  const example = EXAMPLE_WALKTHROUGH[selectedExample];

  return (
    <div className="min-h-screen bg-[#050914] text-slate-100">
      {/* Strict 3-Zone Top Navigation Contract */}
      <header className="max-w-7xl mx-auto px-6 h-20 flex items-center justify-between gap-8 border-b border-slate-800/70">
        <button
          type="button"
          onClick={() => onNavigate('landing')}
          className="font-display text-lg font-bold tracking-tight text-slate-100 whitespace-nowrap shrink-0 cursor-pointer"
        >
          AI Scam Shield
        </button>

        <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-300">
          <a href="#capabilities" className="hover:text-cyan-300 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0">
            Capabilities
          </a>
          <a href="#architecture" className="hover:text-cyan-300 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0">
            Architecture
          </a>
          <button
            type="button"
            onClick={() => onNavigate('awareness')}
            className="hover:text-cyan-300 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Awareness
          </button>
          <button
            type="button"
            onClick={() => onNavigate('reporting')}
            className="hover:text-cyan-300 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Reporting
          </button>
        </nav>

        <div className="flex items-center shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('dashboard')}
            className="px-4 py-2 text-xs font-semibold rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Open Workspace
          </button>
        </div>
      </header>

      <main>
        {/* Hero 2-Column Split */}
        <section className="max-w-7xl mx-auto px-6 py-16 lg:py-20">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-stretch">
            <div className="lg:col-span-6 flex flex-col justify-center space-y-6">
              <div className="text-sm font-medium text-cyan-400">
                Detect · Explain · Prevent
              </div>
              <h1 className="font-display text-[clamp(2.25rem,4vw,3.6rem)] font-bold leading-[1.1] tracking-tight text-slate-50 text-balance">
                Evidence-based scam detection built to explain every warning.
              </h1>
              <p className="text-base text-slate-300 leading-relaxed max-w-xl">
                AI Scam Shield inspects suspicious SMS and WhatsApp messages, phishing emails, deceptive URLs, and uploaded screenshots across four independent detection layers—combining deterministic rules, machine learning, safe URL sandboxing, and Gemini semantic analysis.
              </p>

              <div className="flex flex-wrap items-center gap-5 pt-2">
                <button
                  type="button"
                  onClick={() => onNavigate('dashboard')}
                  className="inline-flex items-center gap-2.5 px-6 py-3 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition-colors whitespace-nowrap cursor-pointer"
                >
                  Launch Security Workspace
                  <ArrowRight className="w-4 h-4" />
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate('awareness')}
                  className="inline-flex items-center gap-2 text-sm font-medium text-slate-300 hover:text-cyan-300 transition-colors cursor-pointer whitespace-nowrap"
                >
                  <BookOpen className="w-4 h-4" />
                  Explore Scam Awareness
                </button>
              </div>
            </div>

            <div className="lg:col-span-6">
              <div className="h-full min-h-[300px] lg:min-h-[420px] rounded-xl overflow-hidden border border-slate-800 bg-[#0B1222] relative">
                {!heroImgFailed ? (
                  <img
                    src="/src/assets/images/hero_shield_network_1796536909076.jpg"
                    alt="AI Scam Shield multi-layer security inspection architecture"
                    referrerPolicy="no-referrer"
                    onError={() => setHeroImgFailed(true)}
                    className="w-full h-full object-cover"
                  />
                ) : (
                  <div className="w-full h-full flex flex-col items-center justify-center p-8 bg-gradient-to-br from-[#0B1222] to-[#050914] text-center space-y-3">
                    <Shield className="w-14 h-14 text-cyan-400" />
                    <div className="text-sm font-medium text-slate-200">
                      Multi-Layer Cyber Defense Engine
                    </div>
                  </div>
                )}
                <div className="absolute inset-0 bg-gradient-to-t from-[#050914]/80 via-transparent to-transparent pointer-events-none" />
              </div>
            </div>
          </div>

          {/* Full-Width 4-Column Pipeline Strip */}
          <div
            id="architecture"
            className="mt-14 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5 border-t border-slate-800/80 pt-10"
          >
            <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-5 space-y-2">
              <div className="text-xs font-mono text-cyan-400">01. Ingestion</div>
              <h2 className="text-base font-semibold text-slate-100">Multi-Modal Inputs</h2>
              <p className="text-xs text-slate-400 leading-relaxed">
                Analyze pasted SMS/WhatsApp text, full email headers and attachments, URLs, and PNG/JPEG screenshots via OCR.
              </p>
            </div>
            <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-5 space-y-2">
              <div className="text-xs font-mono text-cyan-400">02. Detection</div>
              <h2 className="text-base font-semibold text-slate-100">4-Layer Pipeline</h2>
              <p className="text-xs text-slate-400 leading-relaxed">
                Combines regex/heuristic rules, a trained Naive Bayes n-gram classifier, SSRF-safe URL checks, and Gemini AI.
              </p>
            </div>
            <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-5 space-y-2">
              <div className="text-xs font-mono text-cyan-400">03. Calibration</div>
              <h2 className="text-base font-semibold text-slate-100">Risk vs Confidence</h2>
              <p className="text-xs text-slate-400 leading-relaxed">
                Computes calibrated 0–100 risk scores alongside separate model confidence, evidence strength, and external check status.
              </p>
            </div>
            <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-5 space-y-2">
              <div className="text-xs font-mono text-cyan-400">04. Prevention</div>
              <h2 className="text-base font-semibold text-slate-100">Explainable Guidance</h2>
              <p className="text-xs text-slate-400 leading-relaxed">
                Shows verbatim trigger phrases, 5-part plain-language explanations, safety checklists, and official reporting links.
              </p>
            </div>
          </div>
        </section>

        {/* Core Capabilities Bento Section */}
        <section id="capabilities" className="max-w-7xl mx-auto px-6 py-12 border-t border-slate-800/70">
          <div className="max-w-2xl space-y-2 mb-10">
            <h2 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
              Dedicated inspection modules for every attack surface
            </h2>
            <p className="text-sm text-slate-400">
              Select any scanner to inspect suspicious content directly inside the authenticated workspace.
            </p>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Marquee Card 1: Message & Email Analysis */}
            <div className="lg:col-span-7 bg-[#0B1222] border border-slate-800 rounded-xl overflow-hidden flex flex-col sm:flex-row">
              <div className="sm:w-56 shrink-0 bg-[#070C18]">
                <img
                  src="/src/assets/images/module_phishing_lens_1796536909150.jpg"
                  alt="Message and email phishing lens visualization"
                  referrerPolicy="no-referrer"
                  className="w-full h-48 sm:h-full object-cover"
                />
              </div>
              <div className="p-6 flex flex-col justify-between space-y-4">
                <div className="space-y-2">
                  <div className="text-xs text-cyan-400 font-medium">
                    Message & Email Scanners
                  </div>
                  <h3 className="text-lg font-semibold text-slate-100">
                    Detect urgency, OTP traps, and sender spoofing
                  </h3>
                  <p className="text-sm text-slate-400 leading-relaxed">
                    Flags reverse-UPI QR scams, fake job registration fees, webmail HR impersonation, and high-risk attachment extensions without executing files.
                  </p>
                </div>
                <div className="flex flex-wrap gap-3 pt-2">
                  <button
                    type="button"
                    onClick={() => onNavigate('scan-message')}
                    className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-100 text-xs font-medium transition-colors cursor-pointer"
                  >
                    <MessageSquareWarning className="w-3.5 h-3.5 text-cyan-400" />
                    Message Scanner
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigate('scan-email')}
                    className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-100 text-xs font-medium transition-colors cursor-pointer"
                  >
                    <Mail className="w-3.5 h-3.5 text-cyan-400" />
                    Email Analyzer
                  </button>
                </div>
              </div>
            </div>

            {/* Marquee Card 2: SSRF-Safe URL Sandbox */}
            <div className="lg:col-span-5 bg-[#0B1222] border border-slate-800 rounded-xl overflow-hidden flex flex-col">
              <div className="h-40 bg-[#070C18]">
                <img
                  src="/src/assets/images/module_url_sandbox_1796536910058.jpg"
                  alt="Isolated URL inspection sandbox"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                />
              </div>
              <div className="p-6 flex-1 flex flex-col justify-between space-y-4">
                <div className="space-y-2">
                  <div className="text-xs text-cyan-400 font-medium">
                    SSRF-Protected Inspection
                  </div>
                  <h3 className="text-lg font-semibold text-slate-100">
                    Website & Lookalike URL Scanner
                  </h3>
                  <p className="text-sm text-slate-400 leading-relaxed">
                    Inspects redirect chains, punycode homoglyphs, and brand typosquatting server-side with private IP blocking—never opening links in your browser.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => onNavigate('scan-url')}
                  className="self-start inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-100 text-xs font-medium transition-colors cursor-pointer"
                >
                  <Globe className="w-3.5 h-3.5 text-cyan-400" />
                  Inspect a URL
                </button>
              </div>
            </div>

            {/* Secondary Capability Row */}
            <div className="lg:col-span-4 bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-3">
              <ImageIcon className="w-5 h-5 text-cyan-400" />
              <h3 className="text-base font-semibold text-slate-100">Screenshot OCR Analyzer</h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                Upload PNG or JPEG screenshots of suspicious WhatsApp chats or QR payment requests. Validates image magic bytes, extracts text, and scores risk.
              </p>
              <button
                type="button"
                onClick={() => onNavigate('scan-screenshot')}
                className="text-xs font-medium text-cyan-400 hover:text-cyan-300 cursor-pointer"
              >
                Open Screenshot OCR →
              </button>
            </div>

            <div className="lg:col-span-4 bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-3">
              <MessageSquare className="w-5 h-5 text-cyan-400" />
              <h3 className="text-base font-semibold text-slate-100">Multilingual Safety Assistant</h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                Ask recovery and verification questions in English, Hindi, or Tamil. Hardened against prompt injection inside suspicious messages.
              </p>
              <button
                type="button"
                onClick={() => onNavigate('assistant')}
                className="text-xs font-medium text-cyan-400 hover:text-cyan-300 cursor-pointer"
              >
                Ask Safety Assistant →
              </button>
            </div>

            <div className="lg:col-span-4 bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-3">
              <Layers className="w-5 h-5 text-cyan-400" />
              <h3 className="text-base font-semibold text-slate-100">Threat Intelligence & Quizzes</h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                Track your real scan history, category distributions, held-out ML evaluation metrics, and interactive scam recognition quizzes.
              </p>
              <button
                type="button"
                onClick={() => onNavigate('intelligence')}
                className="text-xs font-medium text-cyan-400 hover:text-cyan-300 cursor-pointer"
              >
                View Threat Intelligence →
              </button>
            </div>
          </div>
        </section>

        {/* Illustrative Scam DNA Walkthrough */}
        <section className="max-w-7xl mx-auto px-6 py-12 border-t border-slate-800/70">
          <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 sm:p-8 space-y-6">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <div className="text-xs font-medium text-cyan-400">
                  Illustrative Walkthrough (Static Example)
                </div>
                <h2 className="font-display text-xl sm:text-2xl font-bold text-slate-100 mt-1">
                  How Scam DNA highlights evidence instead of guessing
                </h2>
              </div>

              <div className="flex items-center gap-1 p-1 bg-[#070C18] border border-slate-800 rounded-lg self-start">
                {EXAMPLE_WALKTHROUGH.map((item, idx) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setSelectedExample(idx)}
                    className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                      selectedExample === idx
                        ? 'bg-cyan-500 text-slate-950 font-semibold'
                        : 'text-slate-400 hover:text-slate-100'
                    }`}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 border-t border-slate-800/80 pt-6">
              <div className="lg:col-span-7 bg-[#070C18] border border-slate-800/80 rounded-lg p-5 space-y-3">
                <div className="text-xs text-slate-400">Sample Input Text</div>
                <p className="text-sm text-slate-200 leading-relaxed">
                  {example.text.split(new RegExp(`(${example.highlights.map((h) => h.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`, 'g')).map((chunk, i) =>
                    example.highlights.includes(chunk) ? (
                      <mark key={i} className="bg-red-500/20 text-red-200 border-b border-red-400 px-1 rounded-xs">
                        {chunk}
                      </mark>
                    ) : (
                      <span key={i}>{chunk}</span>
                    )
                  )}
                </p>
              </div>
              <div className="lg:col-span-5 space-y-2.5">
                <div className="text-xs text-slate-400">Extracted Indicators</div>
                <ul className="space-y-2">
                  {example.indicators.map((ind, i) => (
                    <li key={i} className="flex items-start gap-2.5 text-xs text-slate-300">
                      <FileSearch className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                      <span>{ind}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* Quiet Footer */}
      <footer className="max-w-7xl mx-auto px-6 py-10 border-t border-slate-800/70 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-6 text-xs text-slate-400">
        <div className="space-y-1">
          <div className="font-display font-semibold text-slate-200">
            AI Scam Shield · Detect. Explain. Prevent.
          </div>
          <p>
            Automated risk analysis supports human judgment and cannot guarantee legitimacy.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-6">
          <button type="button" onClick={() => onNavigate('awareness')} className="hover:text-slate-200 cursor-pointer">
            Scam Awareness
          </button>
          <button type="button" onClick={() => onNavigate('reporting')} className="hover:text-slate-200 cursor-pointer">
            India Cybercrime Helpline 1930
          </button>
          <span className="inline-flex items-center gap-1.5 text-slate-500">
            <Lock className="w-3.5 h-3.5" />
            Server-side key isolation
          </span>
          <span className="inline-flex items-center gap-1.5 text-slate-500">
            <ShieldAlert className="w-3.5 h-3.5" />
            SSRF-safe inspection
          </span>
        </div>
      </footer>
    </div>
  );
}
