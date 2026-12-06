import type { IndicatorSeverity, ScamIndicator } from '../../../src/types/scam.ts';
import { extractUrlsFromText } from '../utils/sanitizer.ts';

interface RuleDefinition {
  id: string;
  name: string;
  severity: IndicatorSeverity;
  weight: number;
  pattern: RegExp;
  explanation: string;
  categoryHint: string;
}

const RULES: RuleDefinition[] = [
  {
    id: 'otp_credential_harvest',
    name: 'OTP / Credential Harvesting',
    severity: 'critical',
    weight: 30,
    pattern: /\b(share|send|forward|enter|verify|submit)\b[^.\n]{0,45}\b(otp|mpin|pin|cvv|password|passcode|seed phrase|aadhaar|ssn|2fa code)\b/i,
    explanation: 'Requests sensitive authentication secrets (OTP, PIN, CVV, password, or recovery phrase) that legitimate institutions never ask you to share.',
    categoryHint: 'OTP / Credential Theft',
  },
  {
    id: 'upi_payment_trap',
    name: 'Suspicious Payment / UPI Request',
    severity: 'critical',
    weight: 28,
    pattern: /\b(scan\s+(?:this\s+)?qr|enter\s+(?:your\s+)?upi\s*pin|pay\s+(?:a\s+)?(?:processing|registration|verification|clearance|delivery|refundable)\s+(?:fee|charge|deposit)|send\s+usdt|gift\s*card)\b/i,
    explanation: 'Uses classic advance-fee or reverse-UPI tricks (such as asking for a UPI PIN or QR scan to "receive" money, or charging fees before releasing a reward or job).',
    categoryHint: 'Payment / UPI Fraud',
  },
  {
    id: 'urgency_deadline',
    name: 'Artificial Urgency',
    severity: 'high',
    weight: 18,
    pattern: /\b(urgent|immediately|within\s+\d+\s*(?:hours?|hrs?|minutes?|mins?)|today\s+only|expires?\s+tonight|last\s+warning|final\s+reminder|act\s+now|turant|abhi)\b/i,
    explanation: 'Creates time pressure to stop you from verifying the request through official channels.',
    categoryHint: 'Social Engineering',
  },
  {
    id: 'legal_account_threat',
    name: 'Intimidation / Suspension Threat',
    severity: 'high',
    weight: 22,
    pattern: /\b(account\s+(?:will\s+be\s+)?(?:blocked|suspended|frozen|deactivated)|power\s+(?:connection\s+)?(?:will\s+be\s+)?disconnected|arrest\s+warrant|cyber\s*(?:crime|cell|police)|legal\s+action|court\s+summons|permanently\s+deleted)\b/i,
    explanation: 'Threatens sudden account suspension, utility disconnection, or legal arrest to induce panic.',
    categoryHint: 'Impersonation / Extortion',
  },
  {
    id: 'impersonation_brand_gov',
    name: 'Authority or Brand Impersonation',
    severity: 'high',
    weight: 16,
    pattern: /\b(sbi|hdfc|icici|axis\s*bank|rbi|reserve\s*bank|income\s*tax|trai|cbi|fedex|dhl|customs\s*department|uidai|parivahan|amazon\s*hr|google\s*india|microsoft\s*security)\b/i,
    explanation: 'References trusted banks, logistics carriers, tech companies, or government authorities commonly impersonated in phishing campaigns.',
    categoryHint: 'Impersonation',
  },
  {
    id: 'unrealistic_reward',
    name: 'Unrealistic Reward / Prize Claim',
    severity: 'high',
    weight: 22,
    pattern: /\b(congratulations!?\s+you\s+(?:have\s+)?won|lucky\s+draw|lottery|claim\s+(?:your\s+)?(?:free|prize|macbook|iphone|car)|guaranteed\s+\d+%\s+(?:profit|return)|double\s+your\s+(?:money|crypto))\b/i,
    explanation: 'Promises an unexpected prize, lottery win, or guaranteed investment return—a hallmark of reward and investment fraud.',
    categoryHint: 'Reward / Investment Scam',
  },
  {
    id: 'fake_job_wfh',
    name: 'Suspicious Job / Task Offer',
    severity: 'high',
    weight: 20,
    pattern: /\b(earn\s+(?:rs\.?|inr|\$)?\s*\d[\d,]*\s*(?:daily|per\s+day|weekly)|work\s+from\s+home.{0,40}(?:like|review|telegram|whatsapp)|training\s+kit\s+charge|laptop\s+verification\s+fee|hr\.recruiter.*@gmail\.com)\b/i,
    explanation: 'Exhibits fake job/internship scam traits such as unrealistic daily payouts for simple tasks, Telegram-only recruiting, or upfront fees.',
    categoryHint: 'Fake Job / Internship',
  },
  {
    id: 'remote_access_trap',
    name: 'Remote Access Software Request',
    severity: 'critical',
    weight: 30,
    pattern: /\b(anydesk|teamviewer|quicksupport|rustdesk|ultraviewer)\b/i,
    explanation: 'Asks you to install remote-control software, allowing attackers full access to your device and banking apps.',
    categoryHint: 'Tech Support / Remote Access Scam',
  },
  {
    id: 'url_shortener_or_suspicious_tld',
    name: 'Shortened or High-Risk Link Pattern',
    severity: 'medium',
    weight: 16,
    pattern: /(?:https?:\/\/(?:bit\.ly|tinyurl\.com|rb\.gy|cutt\.ly|shorturl\.at|t\.co)\/[^\s]+|https?:\/\/\d{1,3}(?:\.\d{1,3}){3}|https?:\/\/[^\s]*\.(?:xyz|top|click|tk|buzz|gq|ml)(?:\/|\b))/i,
    explanation: 'Contains a shortened URL, raw IP address link, or high-abuse top-level domain that masks the real destination.',
    categoryHint: 'Phishing Link',
  },
  {
    id: 'dangerous_attachment_ref',
    name: 'High-Risk Attachment Reference',
    severity: 'critical',
    weight: 26,
    pattern: /\b[\w.-]+\.(?:apk|exe|scr|bat|vbs|js|ps1|iso|xlsm|html\.zip)\b/i,
    explanation: 'References executable, script, or mobile installer attachments (.apk, .exe, .html.zip) frequently used to deliver malware or credential harvesters.',
    categoryHint: 'Malware / Attachment Phishing',
  },
  {
    id: 'hi_otp_kyc_demand',
    name: 'Hindi Credential / KYC Harvesting',
    severity: 'critical',
    weight: 30,
    pattern: /(?:(?:ओटीपी|पिन|पासवर्ड|सीवीवी|केवाईसी|वेरिफिकेशन कोड)\s*(?:साझा करें|बताएं|भेजें|दर्ज करें|अपडेट करें|फॉरवर्ड करें|भरें)|(?:केवाईसी\s*अपडेट|ओटीपी\s*(?:शेयर|साझा|बता|भेज|फॉरवर्ड)|otp\s*(?:bhejo|bhejein|share\s*karo|batao)))/iu,
    explanation: 'Detected Hindi or Hinglish demand asking you to share an OTP, PIN, password, or complete urgent KYC.',
    categoryHint: 'OTP / Credential Theft',
  },
  {
    id: 'hi_account_arrest_threat',
    name: 'Hindi Intimidation / Account Block Threat',
    severity: 'high',
    weight: 24,
    pattern: /(?:खाता\s*(?:आज\s*)?(?:बंद|ब्लॉक|फ्रीज)\s*(?:हो जाएगा|कर दिया जाएगा)|बिजली\s*(?:कट जाएगी|काट दी जाएगी)|गिरफ्तारी\s*वारंट|साइबर\s*(?:पुलिस|सेल)[^.\n]{0,30}(?:जुर्माना|कार्रवाई|गिरफ्तारी)|सिम\s*कार्ड\s*\d+\s*घंटे\s*में\s*बंद)/iu,
    explanation: 'Detected Hindi intimidation claiming imminent bank account closure, SIM deactivation, power cut, or arrest warrant.',
    categoryHint: 'Impersonation / Extortion',
  },
  {
    id: 'hi_upi_reward_job_trap',
    name: 'Hindi Payment / Lottery / Job Fee Trap',
    severity: 'high',
    weight: 26,
    pattern: /(?:यूपीआई\s*पिन\s*(?:दर्ज|डालें)|क्यूआर\s*कोड\s*स्कैन|प्रोसेसिंग\s*(?:फीस|शुल्क)|रजिस्ट्रेशन\s*(?:शुल्क|फीस)\s*जमा|फाइल\s*चार्ज\s*जमा|लॉटरी\s*में[^.\n]{0,25}जीते)/iu,
    explanation: 'Detected Hindi advance-fee, lottery reward, fake job deposit, or reverse-UPI QR/PIN payment trap.',
    categoryHint: 'Payment / UPI Fraud',
  },
  {
    id: 'ta_otp_kyc_demand',
    name: 'Tamil Credential / KYC Harvesting',
    severity: 'critical',
    weight: 30,
    pattern: /(?:(?:ஓடிபி|பின்|கடவுச்சொல்|சிவிவி|கேஒய்சி)(?:\s*எண்ணை)?\s*(?:பகிரவும்|அனுப்பவும்|உள்ளிடுங்கள்|சொல்லுங்கள்|புதுப்பித்து)|(?:கேஒய்சி\s*புதுப்பிப்பு|ஓடிபி\s*(?:அனுப்புங்கள்|சொல்லுங்கள்|பகிரவும்)))/iu,
    explanation: 'Detected Tamil prompt demanding OTP, PIN, password, or urgent KYC verification.',
    categoryHint: 'OTP / Credential Theft',
  },
  {
    id: 'ta_account_arrest_threat',
    name: 'Tamil Intimidation / Account Block Threat',
    severity: 'high',
    weight: 24,
    pattern: /(?:வங்கி\s*கணக்கு[^.\n]{0,16}முடக்கப்படும்|மின்\s*இணைப்பு\s*துண்டிக்கப்படும்|கைது\s*வாரண்ட்|சைபர்\s*(?:போலீசுக்கு|போலீஸ்)[^.\n]{0,25}அபராதம்|சிம்\s*கார்டு[^.\n]{0,20}நிறுத்தப்படும்)/iu,
    explanation: 'Detected Tamil threat warning of bank account freeze, electricity disconnection, SIM shutdown, or arrest warrant.',
    categoryHint: 'Impersonation / Extortion',
  },
  {
    id: 'ta_upi_reward_job_trap',
    name: 'Tamil Payment / Lottery / Job Fee Trap',
    severity: 'high',
    weight: 26,
    pattern: /(?:யுபிஐ\s*பின்\s*உள்ளிடுங்கள்|க்யூஆர்\s*குறியீட்டை\s*ஸ்கேன்|செயலாக்க\s*கட்டணம்|பதிவு\s*கட்டணம்\s*செலுத்தவும்|கட்டணம்\s*செலுத்தவும்|லாட்டரியில்[^.\n]{0,25}வென்றுள்ளீர்கள்)/iu,
    explanation: 'Detected Tamil lottery/reward fee claim, job registration deposit, or reverse-UPI QR/PIN request.',
    categoryHint: 'Payment / UPI Fraud',
  },
];

export interface EmailContextInput {
  senderEmail?: string;
  senderName?: string;
  subject?: string;
  attachmentNames?: string[];
}

import type { BrandImpersonationFinding, PatternFamilyMatch } from '../../../src/types/scam.ts';
import { detectBrandImpersonation } from './brandDetector.ts';

export interface RuleDetectionResult {
  ruleScore: number;
  indicators: ScamIndicator[];
  extractedUrls: string[];
  categoryHint: string;
  matchedPatternFamilies: PatternFamilyMatch[];
  brandImpersonations: BrandImpersonationFinding[];
}

const FREE_WEBMAIL_DOMAINS = new Set(['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'proton.me', 'rediffmail.com']);

interface PatternFamilySpec {
  id: string;
  name: string;
  ruleIds: string[];
  explanation: string;
}

const PATTERN_FAMILIES: PatternFamilySpec[] = [
  {
    id: 'urgency_pressure',
    name: 'Artificial Urgency & Time Pressure',
    ruleIds: ['urgency_deadline'],
    explanation: 'Pushes artificial deadlines ("within 2 hours", "final reminder") to discourage independent verification.',
  },
  {
    id: 'fear_threat',
    name: 'Fear, Suspension & Legal Intimidation',
    ruleIds: ['legal_account_threat', 'hi_account_arrest_threat', 'ta_account_arrest_threat'],
    explanation: 'Threatens account freeze, service disconnection, or cyber-police arrest to trigger panic.',
  },
  {
    id: 'otp_credential_harvest',
    name: 'Credential, OTP & KYC Harvesting',
    ruleIds: ['otp_credential_harvest', 'hi_otp_kyc_demand', 'ta_otp_kyc_demand'],
    explanation: 'Solicits OTPs, banking PINs, passwords, or Aadhaar/PAN details.',
  },
  {
    id: 'payment_diversion',
    name: 'Advance-Fee & Reverse-UPI Diversion',
    ruleIds: ['upi_payment_trap', 'hi_upi_reward_job_trap', 'ta_upi_reward_job_trap'],
    explanation: 'Requires paying upfront fees, entering UPI PINs for "refunds", or buying gift cards/crypto.',
  },
  {
    id: 'unrealistic_reward',
    name: 'Unrealistic Lottery, Prize & Task Payout',
    ruleIds: ['unrealistic_reward', 'fake_job_wfh'],
    explanation: 'Lures victims with unexpected prizes, guaranteed profit returns, or inflated daily task wages.',
  },
  {
    id: 'remote_access_hijack',
    name: 'Remote Device Takeover / Malware Delivery',
    ruleIds: ['remote_access_trap', 'dangerous_attachment_ref'],
    explanation: 'Attempts remote-access tool installation or malicious APK/executable payload execution.',
  },
];

export function runRuleDetection(text: string, emailContext?: EmailContextInput): RuleDetectionResult {
  const combinedText = [
    emailContext?.subject ? `Subject: ${emailContext.subject}` : '',
    emailContext?.senderName ? `Sender Name: ${emailContext.senderName}` : '',
    emailContext?.senderEmail ? `Sender Email: ${emailContext.senderEmail}` : '',
    text,
    emailContext?.attachmentNames?.length ? `Attachments: ${emailContext.attachmentNames.join(', ')}` : '',
  ]
    .filter(Boolean)
    .join('\n');

  const indicators: ScamIndicator[] = [];
  const matchedRuleIds = new Set<string>();
  let rawScore = 0;
  let primaryCategory = 'General Suspicious Content';
  let highestWeight = 0;

  for (const rule of RULES) {
    const match = combinedText.match(rule.pattern);
    if (match) {
      matchedRuleIds.add(rule.id);
      rawScore += rule.weight;
      if (rule.weight > highestWeight) {
        highestWeight = rule.weight;
        primaryCategory = rule.categoryHint;
      }
      const snippet = match[0].trim().slice(0, 180);
      indicators.push({
        name: rule.name,
        severity: rule.severity,
        evidence: snippet,
        explanation: rule.explanation,
        sourceLayer: 'rule',
      });
    }
  }

  // Email-specific sender identity inconsistency check
  if (emailContext?.senderEmail) {
    const emailLower = emailContext.senderEmail.toLowerCase();
    const domain = emailLower.split('@')[1] || '';
    const claimsOfficialEntity = /\b(bank|sbi|hdfc|icici|paypal|amazon|flipkart|microsoft|google|apple|hr|payroll|support|tax|customs)\b/i.test(
      `${emailContext.senderName || ''} ${emailContext.subject || ''}`
    );
    if (claimsOfficialEntity && FREE_WEBMAIL_DOMAINS.has(domain)) {
      rawScore += 24;
      indicators.push({
        name: 'Sender Domain Mismatch',
        severity: 'high',
        evidence: emailContext.senderEmail,
        explanation: `Claims to represent an official brand or corporate HR/support team while sending from a free consumer webmail address (${domain}).`,
        sourceLayer: 'rule',
      });
    }
  }

  // Email attachment extensions check
  if (emailContext?.attachmentNames?.length) {
    const dangerous = emailContext.attachmentNames.filter((name) =>
      /\.(apk|exe|scr|bat|cmd|vbs|ps1|iso|img|xlsm|docm|html|htm|zip)$/i.test(name.trim())
    );
    if (dangerous.length > 0 && !indicators.some((i) => i.name === 'High-Risk Attachment Reference')) {
      rawScore += 25;
      indicators.push({
        name: 'Suspicious Email Attachment Type',
        severity: 'high',
        evidence: dangerous.join(', ').slice(0, 200),
        explanation: 'References executable, macro-enabled, HTML, or archive attachments often used in phishing or malware delivery.',
        sourceLayer: 'rule',
      });
    }
  }

  const extractedUrls = extractUrlsFromText(combinedText);

  // Brand impersonation detector (requires domain/sender corroboration rather than bare brand mention)
  const brandReport = detectBrandImpersonation({
    text: combinedText,
    senderEmail: emailContext?.senderEmail,
    senderName: emailContext?.senderName,
    subject: emailContext?.subject,
    urls: extractedUrls,
  });
  for (const bInd of brandReport.indicators) {
    if (!indicators.some((i) => i.evidence.toLowerCase() === bInd.evidence.toLowerCase() && i.name === bInd.name)) {
      indicators.push(bInd);
      rawScore += 18;
    }
  }

  if (extractedUrls.length > 0 && indicators.length > 0) {
    rawScore += 6;
  }

  // Multi-signal corroboration guard:
  // Isolated urgency or isolated bare brand name WITHOUT links, credentials, threats, or payments must remain Low risk.
  const onlyUrgency =
    matchedRuleIds.size === 1 &&
    matchedRuleIds.has('urgency_deadline') &&
    extractedUrls.length === 0 &&
    brandReport.indicators.length === 0 &&
    indicators.length === 1;

  if (onlyUrgency) {
    rawScore = Math.min(rawScore, 16);
  }

  // Build Scam Pattern Family matches
  const matchedPatternFamilies: PatternFamilyMatch[] = [];
  for (const fam of PATTERN_FAMILIES) {
    const matched = fam.ruleIds.filter((id) => matchedRuleIds.has(id));
    if (matched.length > 0) {
      const matchingIndicators = indicators
        .filter((i) => matched.some((rid) => RULES.find((r) => r.id === rid)?.name === i.name))
        .map((i) => i.evidence);
      matchedPatternFamilies.push({
        id: fam.id,
        name: fam.name,
        confidence: Number(Math.min(0.95, 0.55 + matched.length * 0.15 + (indicators.length > 1 ? 0.15 : 0)).toFixed(2)),
        matchedSignals: matchingIndicators.length > 0 ? matchingIndicators : matched,
        explanation: fam.explanation,
      });
    }
  }
  if (brandReport.indicators.length > 0) {
    matchedPatternFamilies.push({
      id: 'authority_impersonation',
      name: 'Brand & Authority Impersonation',
      confidence: 0.88,
      matchedSignals: brandReport.indicators.map((i) => i.evidence),
      explanation: 'Confirmed domain or sender mismatch against canonical brand or government domains.',
    });
  }

  return {
    ruleScore: Math.min(100, Math.round(rawScore)),
    indicators,
    extractedUrls,
    categoryHint: indicators.length > 0 ? primaryCategory : 'No Clear Scam Pattern Detected',
    matchedPatternFamilies,
    brandImpersonations: brandReport.findings,
  };
}

