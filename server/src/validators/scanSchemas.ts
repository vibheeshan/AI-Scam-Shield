import { z } from 'zod';

export const SupportedLanguageSchema = z.enum(['en', 'hi', 'ta']).default('en');
export const RegionCodeSchema = z.enum(['IN', 'US', 'UK', 'EU', 'GLOBAL']).default('IN');

export const MessageScanRequestSchema = z.object({
  text: z.string().trim().min(5, 'Message text must be at least 5 characters.').max(12000, 'Message exceeds 12,000 character limit.'),
  contextType: z.enum(['sms', 'whatsapp', 'job_offer', 'shopping', 'payment', 'general']).default('general'),
  language: SupportedLanguageSchema,
  redactSensitive: z.boolean().default(true),
});

export const UrlScanRequestSchema = z.object({
  url: z.string().trim().min(4, 'URL is required.').max(2048, 'URL exceeds 2,048 character limit.'),
  language: SupportedLanguageSchema,
  checkExternalReputation: z.boolean().default(true),
});

export const EmailScanRequestSchema = z.object({
  subject: z.string().trim().max(300, 'Subject exceeds 300 characters.').default(''),
  senderEmail: z.string().trim().max(254, 'Sender email exceeds 254 characters.').default(''),
  senderName: z.string().trim().max(160, 'Sender name exceeds 160 characters.').default(''),
  body: z.string().trim().min(10, 'Email content must be at least 10 characters.').max(20000, 'Email body exceeds 20,000 character limit.'),
  attachmentNames: z.array(z.string().trim().max(180)).max(20).default([]),
  language: SupportedLanguageSchema,
  redactSensitive: z.boolean().default(true),
});

export const TranscriptScanRequestSchema = z.object({
  transcript: z.string().trim().min(15, 'Call transcript must be at least 15 characters.').max(20000, 'Transcript exceeds 20,000 character limit.'),
  callerClaimedRole: z.string().trim().max(120, 'Caller claimed role exceeds 120 characters.').default(''),
  language: SupportedLanguageSchema,
  redactSensitive: z.boolean().default(true),
});

export const AssistantChatRequestSchema = z.object({
  message: z.string().trim().min(2, 'Please enter a question.').max(4000, 'Message exceeds 4,000 character limit.'),
  history: z.array(
    z.object({
      role: z.enum(['user', 'assistant']),
      content: z.string().max(4000),
    })
  ).max(20).default([]),
  language: SupportedLanguageSchema,
  region: RegionCodeSchema,
  attachedScanSummary: z.string().max(1500).optional(),
});

export const ScanInputTypeSchema = z.enum([
  'message',
  'url',
  'email',
  'screenshot',
  'qr',
  'document',
  'transcript',
]);

export const DetectionFeedbackRequestSchema = z.object({
  scanHash: z.string().trim().min(8, 'Scan hash is required.').max(128),
  inputType: ScanInputTypeSchema,
  reportedRiskLevel: z.enum(['low', 'medium', 'high', 'critical']),
  expectedVerdict: z.enum(['false_positive', 'false_negative', 'category_mismatch']),
  notes: z.string().trim().min(5, 'Please briefly explain why the classification looks incorrect.').max(500),
  samplePreview: z.string().trim().max(300).optional(),
});

export const GeminiIndicatorSchema = z.object({
  name: z.string().min(1).max(120),
  severity: z.enum(['low', 'medium', 'high', 'critical']),
  evidence: z.string().min(1).max(400),
  explanation: z.string().min(1).max(600),
});

export const GeminiSemanticOutputSchema = z.object({
  semanticRiskScore: z.number().min(0).max(100),
  scamCategory: z.string().min(1).max(80),
  summary: z.string().min(1).max(1000),
  indicators: z.array(GeminiIndicatorSchema).max(12),
  recommendedActions: z.array(z.string().min(1).max(500)).min(2).max(10),
  explainableBreakdown: z.object({
    whatDetected: z.string().min(1).max(1200),
    whySuspicious: z.string().min(1).max(1200),
    concerningParts: z.string().min(1).max(1200),
    potentialRisk: z.string().min(1).max(1200),
    nextSteps: z.string().min(1).max(1200),
  }),
});

export const ScamAnalysisResponseSchema = z.object({
  riskScore: z.number().min(0).max(100),
  riskLevel: z.enum(['low', 'medium', 'high', 'critical']),
  confidence: z.number().min(0).max(1),
  evidenceStrength: z.enum(['weak', 'moderate', 'strong']),
  inputType: ScanInputTypeSchema,
  scamCategory: z.string().min(1).max(80),
  summary: z.string().min(1).max(1000),
  indicators: z.array(
    z.object({
      name: z.string().min(1).max(120),
      severity: z.enum(['low', 'medium', 'high', 'critical']),
      evidence: z.string().min(1).max(400),
      explanation: z.string().min(1).max(600),
      sourceLayer: z.enum(['rule', 'ml', 'url_reputation', 'ai_semantic', 'ocr']),
      contributionPoints: z.number().min(0).max(100).optional(),
    })
  ),
  recommendedActions: z.array(z.string().min(1).max(500)),
  explainableBreakdown: z.object({
    whatDetected: z.string(),
    whySuspicious: z.string(),
    concerningParts: z.string(),
    potentialRisk: z.string(),
    nextSteps: z.string(),
  }),
  signalBreakdown: z.object({
    ruleScore: z.number().min(0).max(100),
    mlProbability: z.number().min(0).max(1),
    urlReputationScore: z.number().min(0).max(100).nullable(),
    aiSemanticScore: z.number().min(0).max(100),
    weightsUsed: z.record(z.string(), z.number()),
    layerContributions: z.record(z.string(), z.number()).optional(),
    topMlTokens: z.array(z.object({ token: z.string(), weight: z.number() })),
    verifiedAiIndicatorsCount: z.number().int().min(0).optional(),
    rejectedAiIndicatorsCount: z.number().int().min(0).optional(),
    matchedPatternFamilies: z
      .array(
        z.object({
          id: z.string(),
          name: z.string(),
          confidence: z.number().min(0).max(1),
          matchedSignals: z.array(z.string()),
          explanation: z.string(),
        })
      )
      .optional(),
    brandImpersonations: z
      .array(
        z.object({
          claimedBrand: z.string(),
          officialDomains: z.array(z.string()),
          observedDomain: z.string().nullable(),
          status: z.enum(['mismatch', 'lookalike', 'official_match', 'uncorroborated_mention']),
          explanation: z.string(),
        })
      )
      .optional(),
  }),
  verificationSummary: z
    .object({
      checked: z.array(z.string()),
      couldNotVerify: z.array(z.string()),
    })
    .optional(),
  externalChecks: z.object({
    performed: z.boolean(),
    results: z.array(
      z.object({
        provider: z.string(),
        status: z.enum(['clean', 'flagged', 'unavailable', 'error']),
        detail: z.string(),
        checkedAt: z.string().optional(),
      })
    ),
  }),
  language: SupportedLanguageSchema,
  extractedText: z.string().optional(),
  urlInspection: z
    .object({
      submittedUrl: z.string(),
      normalizedUrl: z.string(),
      hostname: z.string(),
      isHttps: z.boolean(),
      statusCode: z.number().nullable(),
      redirectChain: z.array(z.string()),
      finalUrl: z.string(),
      lookalikeTarget: z.string().nullable(),
      resolvedIps: z.array(z.string()),
      inspectionError: z.string().nullable(),
    })
    .optional(),
  qrDetails: z
    .object({
      decodedPayload: z.string(),
      payloadType: z.enum(['url', 'upi', 'tel', 'sms', 'wifi', 'text']),
      upiDetails: z
        .object({
          payeeAddress: z.string().nullable(),
          payeeName: z.string().nullable(),
          amount: z.string().nullable(),
          note: z.string().nullable(),
        })
        .optional(),
      neverOpenedNotice: z.string(),
    })
    .optional(),
  documentDetails: z
    .object({
      fileName: z.string(),
      mimeType: z.string(),
      extractionMethod: z.enum(['pdf_text_stream', 'gemini_multimodal_ocr', 'utf8_text']),
      extractedLength: z.number().int().min(0),
      anomalies: z.array(z.string()),
    })
    .optional(),
  sanitizedPreview: z.string(),
  sanitizedHash: z.string(),
  disclaimer: z.string(),
});
