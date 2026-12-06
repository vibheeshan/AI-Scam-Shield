import type { BrandImpersonationFinding, ScamIndicator } from '../../../src/types/scam.ts';
import { extractUrlsFromText } from '../utils/sanitizer.ts';

interface BrandEntry {
  brand: string;
  aliases: RegExp;
  officialDomains: string[];
  lookalikeTokens: string[];
}

const BRAND_REGISTRY: BrandEntry[] = [
  {
    brand: 'State Bank of India (SBI)',
    aliases: /\b(sbi|state\s*bank\s*of\s*india|yono\s*sbi)\b/i,
    officialDomains: ['sbi.co.in', 'onlinesbi.sbi', 'sbicard.com'],
    lookalikeTokens: ['sbi', 'onlinesbi', 'yonosbi'],
  },
  {
    brand: 'HDFC Bank',
    aliases: /\b(hdfc|hdfc\s*bank)\b/i,
    officialDomains: ['hdfcbank.com', 'hdfc.com'],
    lookalikeTokens: ['hdfc', 'hdfcbank'],
  },
  {
    brand: 'ICICI Bank',
    aliases: /\b(icici|icici\s*bank|imobile)\b/i,
    officialDomains: ['icicibank.com', 'icici.com'],
    lookalikeTokens: ['icici', 'icicibank'],
  },
  {
    brand: 'Axis Bank',
    aliases: /\b(axis\s*bank)\b/i,
    officialDomains: ['axisbank.com'],
    lookalikeTokens: ['axisbank'],
  },
  {
    brand: 'Reserve Bank of India (RBI)',
    aliases: /\b(rbi|reserve\s*bank\s*of\s*india)\b/i,
    officialDomains: ['rbi.org.in'],
    lookalikeTokens: ['rbi', 'reservebank'],
  },
  {
    brand: 'Income Tax Department / E-Filing',
    aliases: /\b(income\s*tax|e-?filing\s*tax|tax\s*refund\s*india)\b/i,
    officialDomains: ['incometax.gov.in', 'incometaxindia.gov.in'],
    lookalikeTokens: ['incometax', 'itrefund'],
  },
  {
    brand: 'UIDAI / Aadhaar',
    aliases: /\b(uidai|myaadhaar)\b/i,
    officialDomains: ['uidai.gov.in', 'myaadhaar.uidai.gov.in'],
    lookalikeTokens: ['uidai', 'aadhaar'],
  },
  {
    brand: 'TRAI / DoT Telecom',
    aliases: /\b(trai|telecom\s*regulatory|sanchar\s*saathi)\b/i,
    officialDomains: ['trai.gov.in', 'sancharsaathi.gov.in', 'dot.gov.in'],
    lookalikeTokens: ['trai', 'sancharsaathi'],
  },
  {
    brand: 'PayPal',
    aliases: /\b(paypal|paypa1)\b/i,
    officialDomains: ['paypal.com', 'paypal.me'],
    lookalikeTokens: ['paypal', 'paypa1'],
  },
  {
    brand: 'PhonePe / Paytm / UPI',
    aliases: /\b(phonepe|paytm|npci|bhim\s*upi)\b/i,
    officialDomains: ['phonepe.com', 'paytm.com', 'npci.org.in', 'bhimupi.org.in'],
    lookalikeTokens: ['phonepe', 'paytm', 'npci', 'bhim'],
  },
  {
    brand: 'Amazon',
    aliases: /\b(amazon|amaz0n|amazon\s*hr|amazon\s*pay)\b/i,
    officialDomains: ['amazon.com', 'amazon.in', 'amazon.co.uk'],
    lookalikeTokens: ['amazon', 'amaz0n'],
  },
  {
    brand: 'Flipkart',
    aliases: /\b(flipkart)\b/i,
    officialDomains: ['flipkart.com'],
    lookalikeTokens: ['flipkart'],
  },
  {
    brand: 'Microsoft',
    aliases: /\b(microsoft|micr0soft|office\s*365)\b/i,
    officialDomains: ['microsoft.com', 'live.com', 'office.com', 'outlook.com'],
    lookalikeTokens: ['microsoft', 'micr0soft'],
  },
  {
    brand: 'Google',
    aliases: /\b(google\s*support|google\s*india|g00gle)\b/i,
    officialDomains: ['google.com', 'google.co.in', 'accounts.google.com'],
    lookalikeTokens: ['google', 'g00gle'],
  },
  {
    brand: 'FedEx / DHL Customs',
    aliases: /\b(fedex|dhl\s*(?:express|customs|parcel)?)\b/i,
    officialDomains: ['fedex.com', 'dhl.com'],
    lookalikeTokens: ['fedex', 'dhl'],
  },
];

const FREE_WEBMAIL_DOMAINS = new Set([
  'gmail.com',
  'yahoo.com',
  'hotmail.com',
  'outlook.com',
  'proton.me',
  'rediffmail.com',
]);

function matchesOfficialDomain(host: string, officialDomains: string[]): boolean {
  const clean = host.toLowerCase().replace(/^www\./, '');
  return officialDomains.some((dom) => clean === dom || clean.endsWith(`.${dom}`));
}

function extractHostnames(text: string, urls: string[]): string[] {
  const hosts = new Set<string>();
  for (const raw of urls) {
    try {
      const u = new URL(raw);
      hosts.add(u.hostname.toLowerCase());
    } catch {
      // Ignore unparseable URL
    }
  }
  const inlineHosts = text.match(/\b[a-z0-9-]{2,}\.(?:xyz|top|click|tk|buzz|gq|ml|com|in|co\.in|org|net)\b/gi) || [];
  for (const h of inlineHosts) {
    if (!h.includes('@')) {
      hosts.add(h.toLowerCase());
    }
  }
  return Array.from(hosts);
}

export interface BrandImpersonationReport {
  findings: BrandImpersonationFinding[];
  indicators: ScamIndicator[];
  impersonationScore: number;
}

export function detectBrandImpersonation(params: {
  text: string;
  senderEmail?: string;
  senderName?: string;
  subject?: string;
  urls?: string[];
}): BrandImpersonationReport {
  const fullContext = [
    params.subject || '',
    params.senderName || '',
    params.senderEmail || '',
    params.text,
  ]
    .filter(Boolean)
    .join('\n');

  const urls = params.urls ?? extractUrlsFromText(fullContext);
  const hostnames = extractHostnames(fullContext, urls);
  const senderDomain = params.senderEmail?.includes('@')
    ? params.senderEmail.split('@')[1]?.toLowerCase() || ''
    : '';

  const findings: BrandImpersonationFinding[] = [];
  const indicators: ScamIndicator[] = [];
  let impersonationScore = 0;

  for (const entry of BRAND_REGISTRY) {
    const claimed = entry.aliases.test(fullContext);
    const domainMentionedInHosts = hostnames.filter(
      (h) => !matchesOfficialDomain(h, entry.officialDomains) && entry.lookalikeTokens.some((tok) => h.includes(tok))
    );
    const officialHostMatch = hostnames.find((h) => matchesOfficialDomain(h, entry.officialDomains));
    const officialSenderMatch = senderDomain && matchesOfficialDomain(senderDomain, entry.officialDomains);

    if (domainMentionedInHosts.length > 0) {
      const targetHost = domainMentionedInHosts[0];
      impersonationScore += 32;
      const finding: BrandImpersonationFinding = {
        claimedBrand: entry.brand,
        officialDomains: entry.officialDomains,
        observedDomain: targetHost,
        status: 'lookalike',
        explanation: `Domain "${targetHost}" contains "${entry.brand}" naming but does not belong to official domains (${entry.officialDomains.join(', ')}).`,
      };
      findings.push(finding);
      indicators.push({
        name: `Brand Domain Impersonation (${entry.brand})`,
        severity: 'critical',
        evidence: targetHost,
        explanation: finding.explanation,
        sourceLayer: 'rule',
      });
      continue;
    }

    if (!claimed) continue;

    // Claimed brand in text/senderName with mismatching sender domain or non-official link
    if (senderDomain && !officialSenderMatch) {
      const isFreeWebmail = FREE_WEBMAIL_DOMAINS.has(senderDomain);
      impersonationScore += isFreeWebmail ? 28 : 24;
      const finding: BrandImpersonationFinding = {
        claimedBrand: entry.brand,
        officialDomains: entry.officialDomains,
        observedDomain: senderDomain,
        status: 'mismatch',
        explanation: `Claims "${entry.brand}" identity while sending from "${senderDomain}" instead of official domains (${entry.officialDomains.join(', ')}).`,
      };
      findings.push(finding);
      indicators.push({
        name: `Sender Authority Mismatch (${entry.brand})`,
        severity: 'high',
        evidence: params.senderEmail || senderDomain,
        explanation: finding.explanation,
        sourceLayer: 'rule',
      });
      continue;
    }

    const suspiciousNonOfficialHost = hostnames.find(
      (h) => !matchesOfficialDomain(h, entry.officialDomains) && !FREE_WEBMAIL_DOMAINS.has(h)
    );
    if (suspiciousNonOfficialHost && !officialHostMatch) {
      impersonationScore += 22;
      const finding: BrandImpersonationFinding = {
        claimedBrand: entry.brand,
        officialDomains: entry.officialDomains,
        observedDomain: suspiciousNonOfficialHost,
        status: 'mismatch',
        explanation: `References "${entry.brand}" while directing to unrelated domain "${suspiciousNonOfficialHost}" rather than ${entry.officialDomains[0]}.`,
      };
      findings.push(finding);
      indicators.push({
        name: `Unofficial Brand Destination (${entry.brand})`,
        severity: 'high',
        evidence: suspiciousNonOfficialHost,
        explanation: finding.explanation,
        sourceLayer: 'rule',
      });
      continue;
    }

    if (officialHostMatch || officialSenderMatch) {
      findings.push({
        claimedBrand: entry.brand,
        officialDomains: entry.officialDomains,
        observedDomain: officialHostMatch || senderDomain || null,
        status: 'official_match',
        explanation: `Matched official domain "${officialHostMatch || senderDomain}" for ${entry.brand}.`,
      });
    } else {
      // Single brand mention without spoofed domain or mismatched sender must not score high alone
      findings.push({
        claimedBrand: entry.brand,
        officialDomains: entry.officialDomains,
        observedDomain: null,
        status: 'uncorroborated_mention',
        explanation: `Mentions "${entry.brand}" without a verifiable sender domain or external link; no impersonation domain mismatch confirmed.`,
      });
    }
  }

  return {
    findings,
    indicators,
    impersonationScore: Math.min(100, impersonationScore),
  };
}
