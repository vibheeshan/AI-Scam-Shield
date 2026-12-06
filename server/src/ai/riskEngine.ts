import type {
  BrandImpersonationFinding,
  DocumentForensicsDetails,
  EvidenceStrength,
  ExternalCheckResult,
  PatternFamilyMatch,
  QrDecodedDetails,
  RiskLevel,
  ScamAnalysisResponse,
  ScamIndicator,
  ScanInputType,
  SupportedLanguage,
  UrlInspectionDetails,
} from '../../../src/types/scam.ts';
import { ScamAnalysisResponseSchema } from '../validators/scanSchemas.ts';
import type { GeminiSemanticAnalysis } from './geminiAnalyzer.ts';
import type { MlPredictionResult } from './mlClassifier.ts';

export const STANDARD_DISCLAIMER =
  'Automated analysis cannot guarantee whether content is safe or fraudulent. A low score is not proof of legitimacy—always verify independently through official channels.';

export function mapScoreToRiskLevel(score: number): RiskLevel {
  if (score >= 75) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 25) return 'medium';
  return 'low';
}

export interface RiskSynthesisInput {
  inputType: ScanInputType;
  language: SupportedLanguage;
  rawContent?: string;
  ruleScore: number;
  ruleIndicators: ScamIndicator[];
  matchedPatternFamilies?: PatternFamilyMatch[];
  brandImpersonations?: BrandImpersonationFinding[];
  mlResult: MlPredictionResult;
  geminiResult: GeminiSemanticAnalysis;
  urlStructuralScore?: number | null;
  urlIndicators?: ScamIndicator[];
  urlInspection?: UrlInspectionDetails;
  qrDetails?: QrDecodedDetails;
  documentDetails?: DocumentForensicsDetails;
  reputationScore?: number | null;
  externalChecksPerformed: boolean;
  externalResults: ExternalCheckResult[];
  flaggedMaliciousExternally?: boolean;
  extractedText?: string;
  sanitizedPreview: string;
  sanitizedHash: string;
}

/**
 * Verifies that AI-quoted evidence actually exists verbatim inside the submitted input
 * (case-insensitive and whitespace-normalized), rejecting fabricated LLM quotes.
 */
export function verifyEvidenceAgainstSource(evidence: string, sourceText: string): boolean {
  const normalize = (s: string) =>
    s
      .replace(/^["'`“”‘’]+|["'`“”‘’]+$/g, '')
      .replace(/\s+/g, ' ')
      .trim()
      .toLowerCase();

  const cleanEvidence = normalize(evidence);
  const cleanSource = normalize(sourceText);
  if (cleanEvidence.length < 3 || cleanSource.length < 3) {
    return false;
  }
  return cleanSource.includes(cleanEvidence);
}

export function synthesizeCalibratedRisk(input: RiskSynthesisInput): ScamAnalysisResponse {
  const mlScore = Math.round(input.mlResult.scamProbability * 100);
  const rawAiScore = Math.round(input.geminiResult.semanticRiskScore);
  const urlScore = input.urlStructuralScore ?? null;
  const repScore = input.reputationScore ?? null;
  const groundingSource = input.rawContent ?? input.extractedText ?? input.sanitizedPreview;

  // Verify AI semantic indicators against actual submitted content
  const verifiedAiIndicators: ScamIndicator[] = [];
  let rejectedAiIndicatorsCount = 0;

  for (const ind of input.geminiResult.indicators) {
    if (verifyEvidenceAgainstSource(ind.evidence, groundingSource)) {
      verifiedAiIndicators.push({
        name: ind.name,
        severity: ind.severity,
        evidence: ind.evidence,
        explanation: ind.explanation,
        sourceLayer: 'ai_semantic',
      });
    } else {
      rejectedAiIndicatorsCount++;
    }
  }

  // Prevent unverified/fabricated AI assertions from inflating the calibrated risk score
  const hasDeterministicFact =
    input.ruleScore > 0 || (urlScore !== null && urlScore > 0) || Boolean(input.flaggedMaliciousExternally);

  let effectiveAiScore = rawAiScore;
  if (verifiedAiIndicators.length === 0 && !hasDeterministicFact) {
    effectiveAiScore = Math.min(rawAiScore, 24);
  } else if (rejectedAiIndicatorsCount > 0 && verifiedAiIndicators.length === 0) {
    effectiveAiScore = Math.min(rawAiScore, 24);
  } else if (rejectedAiIndicatorsCount > 0 && input.geminiResult.indicators.length > 0) {
    const verifiedRatio = verifiedAiIndicators.length / input.geminiResult.indicators.length;
    const groundedCeiling = Math.min(rawAiScore, 24);
    effectiveAiScore = Math.round(rawAiScore * verifiedRatio + groundedCeiling * (1 - verifiedRatio));
  }

  let weightsUsed: Record<string, number>;
  let rawLayerPoints: Record<string, number>;
  let rawComposite: number;

  if (input.inputType === 'url') {
    if (repScore !== null) {
      weightsUsed = { urlStructure: 0.35, externalReputation: 0.30, aiSemantic: 0.25, mlClassifier: 0.10 };
      rawLayerPoints = {
        urlStructure: 0.35 * (urlScore ?? 0),
        externalReputation: 0.30 * repScore,
        aiSemantic: 0.25 * effectiveAiScore,
        mlClassifier: 0.10 * mlScore,
      };
      rawComposite =
        rawLayerPoints.urlStructure +
        rawLayerPoints.externalReputation +
        rawLayerPoints.aiSemantic +
        rawLayerPoints.mlClassifier;
    } else {
      weightsUsed = { urlStructure: 0.45, aiSemantic: 0.35, mlClassifier: 0.20 };
      rawLayerPoints = {
        urlStructure: 0.45 * (urlScore ?? 0),
        aiSemantic: 0.35 * effectiveAiScore,
        mlClassifier: 0.20 * mlScore,
      };
      rawComposite = rawLayerPoints.urlStructure + rawLayerPoints.aiSemantic + rawLayerPoints.mlClassifier;
    }
  } else if (urlScore !== null) {
    weightsUsed = { ruleEngine: 0.32, mlClassifier: 0.23, aiSemantic: 0.33, embeddedUrl: 0.12 };
    rawLayerPoints = {
      ruleEngine: 0.32 * input.ruleScore,
      mlClassifier: 0.23 * mlScore,
      aiSemantic: 0.33 * effectiveAiScore,
      embeddedUrl: 0.12 * urlScore,
    };
    rawComposite =
      rawLayerPoints.ruleEngine +
      rawLayerPoints.mlClassifier +
      rawLayerPoints.aiSemantic +
      rawLayerPoints.embeddedUrl;
  } else {
    weightsUsed = { ruleEngine: 0.35, mlClassifier: 0.25, aiSemantic: 0.40 };
    rawLayerPoints = {
      ruleEngine: 0.35 * input.ruleScore,
      mlClassifier: 0.25 * mlScore,
      aiSemantic: 0.40 * effectiveAiScore,
    };
    rawComposite = rawLayerPoints.ruleEngine + rawLayerPoints.mlClassifier + rawLayerPoints.aiSemantic;
  }

  const preFloorScore = Math.max(0, Math.min(100, Math.round(rawComposite)));

  // Deterministic safety floors for unambiguous hard signals
  if (input.flaggedMaliciousExternally) {
    rawComposite = Math.max(rawComposite, 82);
  }
  const hasCriticalRule = input.ruleIndicators.some((i) => i.severity === 'critical');
  if (hasCriticalRule && input.ruleScore >= 30 && effectiveAiScore >= 50) {
    rawComposite = Math.max(rawComposite, 60);
  }

  const riskScore = Math.max(0, Math.min(100, Math.round(rawComposite)));
  const riskLevel = mapScoreToRiskLevel(riskScore);

  // Round layer contributions cleanly and capture any deterministic safety-floor adjustment
  const layerContributions: Record<string, number> = {};
  for (const [layerKey, rawPts] of Object.entries(rawLayerPoints)) {
    layerContributions[layerKey] = Number(rawPts.toFixed(1));
  }
  if (riskScore > preFloorScore) {
    layerContributions.safetyFloorBoost = Number((riskScore - preFloorScore).toFixed(1));
  }

  // Merge factual deterministic indicators + strictly verified AI semantic interpretations
  const combinedIndicators: ScamIndicator[] = [
    ...input.ruleIndicators,
    ...(input.urlIndicators ?? []),
    ...verifiedAiIndicators,
  ];

  const dedupedIndicators: ScamIndicator[] = [];
  const seenKeys = new Set<string>();
  for (const ind of combinedIndicators) {
    const key = `${ind.name.toLowerCase()}::${ind.evidence.toLowerCase().slice(0, 40)}`;
    if (!seenKeys.has(key)) {
      seenKeys.add(key);
      dedupedIndicators.push(ind);
    }
  }

  // Assign transparent numeric point contributions per indicator proportional to severity & owning layer budget
  const severityWeights: Record<ScamIndicator['severity'], number> = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1,
  };
  const layerBudget = (layer: ScamIndicator['sourceLayer']): number => {
    if (layer === 'rule') return layerContributions.ruleEngine ?? layerContributions.urlStructure ?? 0;
    if (layer === 'url_reputation') {
      return (
        (layerContributions.urlStructure ?? 0) +
        (layerContributions.embeddedUrl ?? 0) +
        (layerContributions.externalReputation ?? 0)
      );
    }
    if (layer === 'ai_semantic') return layerContributions.aiSemantic ?? 0;
    if (layer === 'ml') return layerContributions.mlClassifier ?? 0;
    return Math.max(layerContributions.ruleEngine ?? 0, layerContributions.aiSemantic ?? 0);
  };

  const layerSeverityTotals = new Map<ScamIndicator['sourceLayer'], number>();
  for (const ind of dedupedIndicators) {
    layerSeverityTotals.set(
      ind.sourceLayer,
      (layerSeverityTotals.get(ind.sourceLayer) ?? 0) + severityWeights[ind.severity]
    );
  }

  const attributedIndicators: ScamIndicator[] = dedupedIndicators.slice(0, 14).map((ind) => {
    const totalW = layerSeverityTotals.get(ind.sourceLayer) || 1;
    const budget = layerBudget(ind.sourceLayer);
    const pts = Number(Math.min(100, Math.max(0.5, (budget * severityWeights[ind.severity]) / totalW)).toFixed(1));
    return {
      ...ind,
      contributionPoints: budget > 0 ? pts : undefined,
    };
  });

  // Calibrated confidence from inter-signal agreement + evidence density (penalized if AI fabricated quotes)
  const activeSignals = [input.ruleScore, mlScore, effectiveAiScore, ...(urlScore !== null ? [urlScore] : [])];
  const mean = activeSignals.reduce((a, b) => a + b, 0) / activeSignals.length;
  const variance = activeSignals.reduce((a, b) => a + (b - mean) ** 2, 0) / activeSignals.length;
  const stdDev = Math.sqrt(variance);

  const agreementFactor = Math.max(0.4, 1 - stdDev / 65);
  const evidenceBonus = Math.min(0.15, attributedIndicators.length * 0.03);
  const externalBonus = input.externalChecksPerformed ? 0.08 : 0;
  const fabricationPenalty = rejectedAiIndicatorsCount * 0.05;
  const confidence = Number(
    Math.min(0.97, Math.max(0.45, 0.55 * agreementFactor + 0.25 + evidenceBonus + externalBonus - fabricationPenalty)).toFixed(2)
  );

  let evidenceStrength: EvidenceStrength = 'weak';
  if (
    attributedIndicators.length >= 3 ||
    input.flaggedMaliciousExternally ||
    (attributedIndicators.length >= 2 && input.ruleScore >= 35)
  ) {
    evidenceStrength = 'strong';
  } else if (attributedIndicators.length >= 1 || input.externalChecksPerformed) {
    evidenceStrength = 'moderate';
  }

  // Honest "What We Checked & Could Not Verify" disclosure
  const checked: string[] = [
    `Deterministic rule engine (${input.ruleIndicators.length} signal${input.ruleIndicators.length === 1 ? '' : 's'} matched across EN/HI/TA patterns)`,
    `Multinomial Naive Bayes Unicode classifier (${Math.round(input.mlResult.scamProbability * 100)}% probability)`,
    `Gemini semantic analysis with verbatim quote grounding (${verifiedAiIndicators.length} verified indicator${verifiedAiIndicators.length === 1 ? '' : 's'})`,
  ];
  if (input.inputType === 'screenshot') {
    checked.push('Image magic-byte check + Gemini Vision OCR text extraction');
  }
  if (input.inputType === 'qr' && input.qrDetails) {
    checked.push(`Offline QR pixel decode (payload type: ${input.qrDetails.payloadType.toUpperCase()})`);
  }
  if (input.inputType === 'document' && input.documentDetails) {
    checked.push(
      `Document signature check & ${input.documentDetails.extractionMethod} extraction (${input.documentDetails.anomalies.length} invoice anomaly flag(s))`
    );
  }
  if (input.urlInspection) {
    checked.push(
      `SSRF-pinned URL structural & redirect inspection (${input.urlInspection.redirectChain.length} hop, lookalike brand check)`
    );
  }
  for (const ext of input.externalResults) {
    if (ext.status === 'clean' || ext.status === 'flagged') {
      checked.push(`${ext.provider} lookup (${ext.status.toUpperCase()})`);
    }
  }

  const couldNotVerify: string[] = [
    'Live bank account, telecom KYC, caller-ID, or government entity ownership registries',
  ];
  const unavailableExt = input.externalResults.filter(
    (ext) => ext.status === 'unavailable' || ext.status === 'error'
  );
  if (unavailableExt.length > 0) {
    couldNotVerify.push(
      `External URL threat feeds unavailable or unconfigured (${unavailableExt.map((e) => e.provider).join(', ')})`
    );
  } else if (!input.externalChecksPerformed) {
    couldNotVerify.push('External URL reputation APIs (no external threat-feed verdict obtained for this scan)');
  }
  if (input.urlInspection?.inspectionError) {
    couldNotVerify.push(`Live HTTP response from target URL (${input.urlInspection.inspectionError})`);
  }
  if (input.inputType === 'screenshot') {
    couldNotVerify.push('Visual image tampering, EXIF authenticity, or QR code target resolution unless uploaded to QR Analyzer');
  }
  if (input.inputType === 'qr') {
    couldNotVerify.push('Live merchant KYC identity behind UPI/QR payee handles');
  }
  if (input.inputType === 'document') {
    couldNotVerify.push('Official government GSTIN/tax portal registry verification or cryptographic PDF digital signatures');
  }
  if (rejectedAiIndicatorsCount > 0) {
    couldNotVerify.push(
      `${rejectedAiIndicatorsCount} ungrounded AI claim(s) could not be matched verbatim in the submission and were excluded from indicators`
    );
  }

  const payload: ScamAnalysisResponse = {
    riskScore,
    riskLevel,
    confidence,
    evidenceStrength,
    inputType: input.inputType,
    scamCategory: input.geminiResult.scamCategory,
    summary: input.geminiResult.summary,
    indicators: attributedIndicators,
    recommendedActions: input.geminiResult.recommendedActions,
    explainableBreakdown: input.geminiResult.explainableBreakdown,
    signalBreakdown: {
      ruleScore: input.ruleScore,
      mlProbability: input.mlResult.scamProbability,
      urlReputationScore: repScore ?? urlScore,
      aiSemanticScore: effectiveAiScore,
      weightsUsed,
      layerContributions,
      topMlTokens: input.mlResult.topTokens,
      verifiedAiIndicatorsCount: verifiedAiIndicators.length,
      rejectedAiIndicatorsCount,
      ...(input.matchedPatternFamilies ? { matchedPatternFamilies: input.matchedPatternFamilies } : {}),
      ...(input.brandImpersonations ? { brandImpersonations: input.brandImpersonations } : {}),
    },
    verificationSummary: {
      checked,
      couldNotVerify,
    },
    externalChecks: {
      performed: input.externalChecksPerformed,
      results: input.externalResults,
    },
    language: input.language,
    ...(input.extractedText ? { extractedText: input.extractedText } : {}),
    ...(input.urlInspection ? { urlInspection: input.urlInspection } : {}),
    ...(input.qrDetails ? { qrDetails: input.qrDetails } : {}),
    ...(input.documentDetails ? { documentDetails: input.documentDetails } : {}),
    sanitizedPreview: input.sanitizedPreview,
    sanitizedHash: input.sanitizedHash,
    disclaimer: STANDARD_DISCLAIMER,
  };

  return ScamAnalysisResponseSchema.parse(payload);
}
