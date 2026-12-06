import type { ScamIndicator } from '../../../src/types/scam.ts';

interface TranscriptPatternSpec {
  id: string;
  name: string;
  severity: ScamIndicator['severity'];
  weight: number;
  pattern: RegExp;
  explanation: string;
}

const TRANSCRIPT_PATTERNS: TranscriptPatternSpec[] = [
  {
    id: 'digital_arrest_extortion',
    name: 'Digital Arrest / Fake Authority Script',
    severity: 'critical',
    weight: 34,
    pattern: /\b(digital\s+arrest|skype\s+(?:statement|interrogation)|customs\s+(?:parcel|drugs|mdma|passport)|cbi\s+officer|narcotics\s+department|money\s+laundering\s+case|stay\s+on\s+(?:the\s+)?(?:video|line)\s+until\s+cleared)\b/i,
    explanation:
      'Matches the classic "Digital Arrest" vishing script where scammers impersonate Customs, CBI, TRAI, or Police over voice/video calls. Indian law enforcement never conducts digital arrests.',
  },
  {
    id: 'isolation_coercion',
    name: 'Victim Isolation & Secrecy Command',
    severity: 'high',
    weight: 26,
    pattern: /\b(do\s+not\s+(?:hang\s+up|disconnect|tell\s+(?:anyone|your\s+family))|keep\s+your\s+camera\s+on|under\s+surveillance|cannot\s+leave\s+the\s+room)\b/i,
    explanation:
      'Isolates the victim from family or bank staff so no one can warn them while extortion or bank transfers occur.',
  },
  {
    id: 'verification_escrow_transfer',
    name: 'Fake Escrow / Verification Transfer Demand',
    severity: 'critical',
    weight: 32,
    pattern: /\b(verification\s+(?:account|transfer|deposit)|rbi\s+(?:escrow|secret\s+account)|priority\s+clearance\s+fee|refundable\s+court\s+bail|transfer\s+your\s+savings\s+for\s+audit)\b/i,
    explanation:
      'No court, police agency, or central bank ever requires transferring personal savings into a "verification" or "escrow" account.',
  },
  {
    id: 'call_forwarding_hijack',
    name: 'Call Forwarding USSD Trick (*401* / *21*)',
    severity: 'critical',
    weight: 34,
    pattern: /(?:\*401\*|\*21\*|\*\*21\*|dial\s+\*401|call\s+forwarding\s+code)/i,
    explanation:
      'Dialing *401* or *21* silently forwards all incoming OTP and bank verification voice calls directly to the attacker’s phone.',
  },
  {
    id: 'trai_sim_block_lure',
    name: 'TRAI / DoT SIM Suspension Vishing Lure',
    severity: 'high',
    weight: 22,
    pattern: /\b(all\s+(?:your\s+)?numbers\s+will\s+be\s+blocked|trai\s+notice|aadhaar\s+linked\s+to\s+illegal\s+sim|press\s+\d+\s+to\s+speak\s+with\s+officer)\b/i,
    explanation:
      'Robocall / IVR impersonation claiming telecom numbers will be disconnected to route victims to fake police agents.',
  },
];

export function detectTranscriptVishingSignals(
  transcript: string,
  callerClaimedRole?: string
): {
  transcriptScore: number;
  indicators: ScamIndicator[];
} {
  const full = callerClaimedRole ? `${callerClaimedRole}\n${transcript}` : transcript;
  const indicators: ScamIndicator[] = [];
  let score = 0;

  for (const spec of TRANSCRIPT_PATTERNS) {
    const match = full.match(spec.pattern);
    if (match) {
      score += spec.weight;
      indicators.push({
        name: spec.name,
        severity: spec.severity,
        evidence: match[0].trim().slice(0, 180),
        explanation: spec.explanation,
        sourceLayer: 'rule',
      });
    }
  }

  return {
    transcriptScore: Math.min(100, score),
    indicators,
  };
}
