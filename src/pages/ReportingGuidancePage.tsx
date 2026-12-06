import { useState } from 'react';
import { AlertTriangle, ExternalLink, PhoneCall, ShieldAlert } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import type { RegionCode } from '../types/scam';

const REPORTING_DIRECTORY: Record<
  RegionCode,
  {
    regionLabel: string;
    emergencyNumber: string;
    emergencyNote: string;
    portals: Array<{ name: string; url: string; purpose: string }>;
  }
> = {
  IN: {
    regionLabel: 'India',
    emergencyNumber: '1930',
    emergencyNote: 'National Cyber Crime Financial Fraud Helpline (call immediately within the Golden Hour to freeze fraudulent UPI/bank transfers).',
    portals: [
      {
        name: 'National Cyber Crime Reporting Portal',
        url: 'https://cybercrime.gov.in',
        purpose: 'Official Ministry of Home Affairs portal to file complaints for financial fraud, phishing, impersonation, and social media scams.',
      },
      {
        name: 'Sanchar Saathi — Chakshu (Report Suspected Fraud Communications)',
        url: 'https://sancharsaathi.gov.in/sfc/',
        purpose: 'Department of Telecommunications portal to report scam calls, SMS, and WhatsApp numbers.',
      },
      {
        name: 'RBI Sachet Portal',
        url: 'https://sachet.rbi.org.in/',
        purpose: 'Report unauthorized deposit-taking schemes, illegal loan apps, and financial entity fraud.',
      },
    ],
  },
  US: {
    regionLabel: 'United States',
    emergencyNumber: 'Your Bank Fraud Desk',
    emergencyNote: 'Contact your bank/card issuer immediately to dispute unauthorized ACH, wire, or card transactions.',
    portals: [
      {
        name: 'FBI Internet Crime Complaint Center (IC3)',
        url: 'https://www.ic3.gov/',
        purpose: 'Official federal reporting hub for cybercrime, phishing, business email compromise, and online fraud.',
      },
      {
        name: 'FTC ReportFraud',
        url: 'https://reportfraud.ftc.gov/',
        purpose: 'Report impersonation, fake jobs, shopping scams, and identity theft.',
      },
    ],
  },
  UK: {
    regionLabel: 'United Kingdom',
    emergencyNumber: '159 (Stop Scams UK)',
    emergencyNote: 'Dial 159 to reach your participating UK bank safely if you suspect financial impersonation.',
    portals: [
      {
        name: 'Action Fraud',
        url: 'https://www.actionfraud.police.uk/',
        purpose: 'National fraud and cybercrime reporting center for England, Wales, and Northern Ireland.',
      },
      {
        name: 'NCSC Suspicious Email Reporting',
        url: 'https://www.ncsc.gov.uk/collection/phishing-scams',
        purpose: 'Guidance and forwarding (report@phishing.gov.uk) for suspicious phishing emails.',
      },
    ],
  },
  EU: {
    regionLabel: 'European Union',
    emergencyNumber: 'National Police / Bank Fraud Line',
    emergencyNote: 'Notify your card issuer immediately under PSD2 unauthorized payment rules.',
    portals: [
      {
        name: 'Europol Cybercrime Reporting Directory',
        url: 'https://www.europol.europa.eu/report-a-crime/report-cybercrime-online',
        purpose: 'Directory linking directly to official national cybercrime reporting portals across EU member states.',
      },
    ],
  },
  GLOBAL: {
    regionLabel: 'Global / Other Regions',
    emergencyNumber: 'Local Bank Fraud Hotline',
    emergencyNote: 'Freeze affected cards/accounts first, then file a formal report with your national cybercrime authority.',
    portals: [
      {
        name: 'Google Safe Browsing — Report Phishing Page',
        url: 'https://safebrowsing.google.com/safebrowsing/report_phish/',
        purpose: 'Submit confirmed phishing URLs to help protect browser users globally.',
      },
      {
        name: 'econsumer.gov (Cross-Border Scams)',
        url: 'https://www.econsumer.gov/',
        purpose: 'International consumer protection network for reporting cross-border online shopping and fraud.',
      },
    ],
  },
};

export function ReportingGuidancePage() {
  const { settings } = useAuth();
  const [region, setRegion] = useState<RegionCode>(settings.region || 'IN');
  const active = REPORTING_DIRECTORY[region];

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
            Official Reporting & Recovery Guidance
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Verified government and banking reporting channels. AI Scam Shield analysis is advisory—always file official incidents with authorities.
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 bg-[#0B1222] border border-slate-800 rounded-lg self-start">
          {(['IN', 'US', 'UK', 'EU', 'GLOBAL'] as RegionCode[]).map((r) => (
            <button
              key={r}
              type="button"
              onClick={() => setRegion(r)}
              className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                region === r
                  ? 'bg-cyan-500 text-slate-950 font-semibold'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              {r}
            </button>
          ))}
        </div>
      </div>

      {/* Distinction Notice */}
      <div className="bg-[#0B1222] border border-amber-500/30 rounded-xl p-5 flex items-start gap-3 text-xs text-slate-300">
        <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
        <div className="space-y-1">
          <div className="font-semibold text-amber-300">
            Platform Analysis vs. Official Law Enforcement Reporting
          </div>
          <p className="leading-relaxed">
            Running a scan on AI Scam Shield evaluates indicators for personal awareness—it does NOT file a police complaint, freeze fraudulent bank transfers, or notify cybercrime agencies. Use the verified portals below to submit formal reports.
          </p>
        </div>
      </div>

      {/* Emergency Helpline Card */}
      <div className="bg-[#0B1222] border border-red-500/35 rounded-xl p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-6">
        <div className="space-y-1.5">
          <div className="inline-flex items-center gap-2 text-xs font-semibold text-red-400">
            <PhoneCall className="w-4 h-4" />
            Emergency Fraud Response ({active.regionLabel})
          </div>
          <div className="text-2xl font-bold font-mono text-slate-100">
            {active.emergencyNumber}
          </div>
          <p className="text-xs text-slate-300 max-w-2xl leading-relaxed">{active.emergencyNote}</p>
        </div>
      </div>

      {/* Official Portals */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        {active.portals.map((portal) => (
          <div key={portal.name} className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 flex flex-col justify-between space-y-4">
            <div className="space-y-2">
              <div className="text-base font-semibold text-slate-100">{portal.name}</div>
              <p className="text-xs text-slate-400 leading-relaxed">{portal.purpose}</p>
            </div>
            <a
              href={portal.url}
              target="_blank"
              rel="noopener noreferrer"
              className="self-start inline-flex items-center gap-2 text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              Visit Official Portal
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          </div>
        ))}
      </div>

      {/* Golden Hour Recovery Checklist */}
      <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-4">
        <div className="flex items-center gap-2 text-slate-100 font-semibold text-base">
          <ShieldAlert className="w-5 h-5 text-cyan-400" />
          What to do immediately if you shared an OTP, password, or sent money
        </div>
        <ol className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs text-slate-300 pt-2">
          <li className="bg-[#070C18] border border-slate-800/80 rounded-lg p-4 space-y-1">
            <div className="font-semibold text-cyan-400">1. Freeze Banking & UPI Access</div>
            <p className="leading-relaxed">Call your bank&apos;s official fraud helpline (not any number inside the suspicious message) to block cards, netbanking, and UPI.</p>
          </li>
          <li className="bg-[#070C18] border border-slate-800/80 rounded-lg p-4 space-y-1">
            <div className="font-semibold text-cyan-400">2. Report Within the First Hour</div>
            <p className="leading-relaxed">In India, dial 1930 and submit transaction UTR/reference numbers at cybercrime.gov.in so funds can be put on hold.</p>
          </li>
          <li className="bg-[#070C18] border border-slate-800/80 rounded-lg p-4 space-y-1">
            <div className="font-semibold text-cyan-400">3. Rotate Passwords & Revoke Devices</div>
            <p className="leading-relaxed">Change email, banking, and social passwords from a clean device, enable 2FA, and uninstall AnyDesk/TeamViewer if installed.</p>
          </li>
          <li className="bg-[#070C18] border border-slate-800/80 rounded-lg p-4 space-y-1">
            <div className="font-semibold text-cyan-400">4. Preserve Evidence</div>
            <p className="leading-relaxed">Save screenshots, sender phone numbers, transaction IDs, and URLs before blocking the scammer for official investigation.</p>
          </li>
        </ol>
      </div>
    </div>
  );
}
