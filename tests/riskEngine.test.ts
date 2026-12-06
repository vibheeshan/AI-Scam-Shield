import { describe, expect, it } from 'vitest';
import { evaluateClassifier } from '../ml/evaluation/evaluate.ts';
import { getGeminiModelId } from '../server/src/ai/geminiAnalyzer.ts';
import { classifyWithMlModel } from '../server/src/ai/mlClassifier.ts';
import {
  mapScoreToRiskLevel,
  synthesizeCalibratedRisk,
  verifyEvidenceAgainstSource,
} from '../server/src/ai/riskEngine.ts';
import { runRuleDetection } from '../server/src/ai/ruleDetector.ts';
import { ScamAnalysisResponseSchema } from '../server/src/validators/scanSchemas.ts';

describe('Rule Detection & ML Classifier', () => {
  it('flags bank KYC OTP phishing SMS with high rule score and indicators', () => {
    const text = 'URGENT: Your SBI account will be suspended within 2 hours. Share OTP at http://sbi-kyc-update.xyz/login';
    const rule = runRuleDetection(text);
    expect(rule.ruleScore).toBeGreaterThanOrEqual(50);
    expect(rule.indicators.some((i) => i.name.includes('OTP'))).toBe(true);
    expect(rule.extractedUrls).toContain('http://sbi-kyc-update.xyz/login');

    const ml = classifyWithMlModel(text);
    expect(ml.scamProbability).toBeGreaterThan(0.7);
    expect(ml.predictedLabel).toBe('scam');
  });

  it('detects sender domain mismatch in impersonated HR email', () => {
    const rule = runRuleDetection('Please pay Rs 1,500 training kit charge before onboarding.', {
      senderName: 'Amazon HR Recruiting',
      senderEmail: 'hr.recruiter.india@gmail.com',
      subject: 'Internship Offer Letter',
      attachmentNames: ['Offer_Letter.apk'],
    });
    expect(rule.indicators.some((i) => i.name === 'Sender Domain Mismatch')).toBe(true);
    expect(rule.indicators.some((i) => i.name === 'High-Risk Attachment Reference')).toBe(true);
    expect(rule.ruleScore).toBeGreaterThanOrEqual(60);
  });

  it('assigns benign campus message low ML probability and zero rule indicators', () => {
    const text = 'Reminder: Team standup starts at 10 AM tomorrow. Please review the sprint notes.';
    const rule = runRuleDetection(text);
    const ml = classifyWithMlModel(text);
    expect(rule.ruleScore).toBe(0);
    expect(rule.indicators).toHaveLength(0);
    expect(ml.scamProbability).toBeLessThan(0.4);
  });

  it('maps risk thresholds, attributes numeric points, discloses verification scope, and validates schema', () => {
    expect(mapScoreToRiskLevel(0)).toBe('low');
    expect(mapScoreToRiskLevel(24)).toBe('low');
    expect(mapScoreToRiskLevel(25)).toBe('medium');
    expect(mapScoreToRiskLevel(49)).toBe('medium');
    expect(mapScoreToRiskLevel(50)).toBe('high');
    expect(mapScoreToRiskLevel(74)).toBe('high');
    expect(mapScoreToRiskLevel(75)).toBe('critical');
    expect(mapScoreToRiskLevel(100)).toBe('critical');

    const prevModel = process.env.GEMINI_MODEL;
    process.env.GEMINI_MODEL = 'gemini-4-hydrogen';
    expect(getGeminiModelId()).toBe('gemini-4-hydrogen');
    if (prevModel === undefined) delete process.env.GEMINI_MODEL;
    else process.env.GEMINI_MODEL = prevModel;

    const rawText = 'URGENT: Please share OTP immediately to verify account.';
    const synthesized = synthesizeCalibratedRisk({
      inputType: 'message',
      language: 'en',
      rawContent: rawText,
      ruleScore: 80,
      ruleIndicators: [
        {
          name: 'OTP / Credential Harvesting',
          severity: 'critical',
          evidence: 'share OTP',
          explanation: 'Asks for OTP.',
          sourceLayer: 'rule',
        },
      ],
      mlResult: { scamProbability: 0.94, topTokens: [{ token: 'otp', weight: 2.1 }], predictedLabel: 'scam' },
      geminiResult: {
        semanticRiskScore: 88,
        scamCategory: 'OTP / Banking Fraud',
        summary: 'High-risk phishing attempt targeting banking credentials.',
        indicators: [
          {
            name: 'Credential Harvesting',
            severity: 'critical',
            evidence: 'share OTP',
            explanation: 'Requests private one-time passcode.',
          },
        ],
        recommendedActions: ['Do not share OTP.', 'Call your bank directly.'],
        explainableBreakdown: {
          whatDetected: 'Urgent KYC suspension claim.',
          whySuspicious: 'Asks for OTP via unverified link.',
          concerningParts: 'share OTP',
          potentialRisk: 'Unauthorized financial debit.',
          nextSteps: 'Delete message and verify in official app.',
        },
      },
      externalChecksPerformed: false,
      externalResults: [{ provider: 'Google Safe Browsing', status: 'unavailable', detail: 'Not configured' }],
      sanitizedPreview: 'URGENT test preview',
      sanitizedHash: 'a'.repeat(64),
    });

    const parsed = ScamAnalysisResponseSchema.safeParse(synthesized);
    expect(parsed.success).toBe(true);
    expect(synthesized.riskScore).toBeGreaterThanOrEqual(75);
    expect(synthesized.riskLevel).toBe('critical');
    expect(synthesized.signalBreakdown.verifiedAiIndicatorsCount).toBe(1);
    expect(synthesized.signalBreakdown.rejectedAiIndicatorsCount).toBe(0);
    expect(synthesized.signalBreakdown.layerContributions?.ruleEngine).toBeCloseTo(28, 1);
    expect(synthesized.indicators[0].contributionPoints).toBeGreaterThan(0);
    expect(synthesized.verificationSummary?.checked.length).toBeGreaterThanOrEqual(3);
    expect(
      synthesized.verificationSummary?.couldNotVerify.some((item) => item.includes('Google Safe Browsing'))
    ).toBe(true);
  });

  it('rejects fabricated AI evidence and prevents unverified AI scores from inflating riskScore', () => {
    const rawContent = 'Hi team, let us sync on the project schedule tomorrow at 10 AM.';
    expect(verifyEvidenceAgainstSource('sync on the   project schedule', rawContent)).toBe(true);
    expect(verifyEvidenceAgainstSource('send your bank OTP now', rawContent)).toBe(false);

    const synthesized = synthesizeCalibratedRisk({
      inputType: 'message',
      language: 'en',
      rawContent,
      ruleScore: 0,
      ruleIndicators: [],
      mlResult: { scamProbability: 0.08, topTokens: [], predictedLabel: 'benign' },
      geminiResult: {
        semanticRiskScore: 95,
        scamCategory: 'Hallucinated Phishing',
        summary: 'Claimed scam without matching phrases.',
        indicators: [
          {
            name: 'Fake Bank Demand',
            severity: 'critical',
            evidence: 'Transfer Rs 50,000 via UPI immediately',
            explanation: 'Fabricated quote not present in submitted text.',
          },
        ],
        recommendedActions: ['Verify with sender.', 'Stay cautious.'],
        explainableBreakdown: {
          whatDetected: 'Meeting message.',
          whySuspicious: 'Unsupported assertion.',
          concerningParts: 'None verified.',
          potentialRisk: 'Low.',
          nextSteps: 'Verify normally.',
        },
      },
      externalChecksPerformed: false,
      externalResults: [],
      sanitizedPreview: rawContent,
      sanitizedHash: 'b'.repeat(64),
    });

    expect(synthesized.indicators).toHaveLength(0);
    expect(synthesized.signalBreakdown.verifiedAiIndicatorsCount).toBe(0);
    expect(synthesized.signalBreakdown.rejectedAiIndicatorsCount).toBe(1);
    expect(synthesized.signalBreakdown.aiSemanticScore).toBeLessThanOrEqual(24);
    expect(synthesized.riskScore).toBeLessThanOrEqual(24);
    expect(synthesized.riskLevel).toBe('low');
  });

  it('produces valid held-out ML evaluation metrics on labeled dataset', () => {
    const metrics = evaluateClassifier();
    expect(metrics.totalSamples).toBeGreaterThanOrEqual(70);
    expect(metrics.testSamples).toBeGreaterThanOrEqual(15);
    expect(metrics.accuracy).toBeGreaterThan(0.75);
    expect(metrics.f1Score).toBeGreaterThan(0.75);
  });
});
