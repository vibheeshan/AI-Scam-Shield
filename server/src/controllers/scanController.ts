import fs from 'fs';
import path from 'path';
import type { NextFunction, Request, Response } from 'express';
import type {
  AuthSessionResponse,
  ExternalCheckResult,
  ScamIndicator,
  TestCoverageDashboardResponse,
  TestSuiteFileSummary,
  UrlInspectionDetails,
} from '../../../src/types/scam.ts';
import { evaluateClassifier } from '../../../ml/evaluation/evaluate.ts';
import {
  analyzeContentWithGemini,
  extractScreenshotTextWithGemini,
  generateSafetyAssistantReply,
} from '../ai/geminiAnalyzer.ts';
import { classifyWithMlModel } from '../ai/mlClassifier.ts';
import {
  analyzeDocumentForensics,
  detectDocumentSignature,
  extractDocumentText,
} from '../ai/documentExtractor.ts';
import { classifyDecodedQrPayload, decodeQrFromImageBuffer } from '../ai/qrDecoder.ts';
import { synthesizeCalibratedRisk } from '../ai/riskEngine.ts';
import { runRuleDetection } from '../ai/ruleDetector.ts';
import { detectTranscriptVishingSignals } from '../ai/transcriptAnalyzer.ts';
import {
  deleteUserScanViaRest,
  getUserScanByIdViaRest,
  listUserScansViaRest,
} from '../database/firestoreRestClient.ts';
import {
  type AuthenticatedRequest,
  DEMO_OFFLINE_TOKEN,
  isDemoModeEnabled,
  isDeveloperToken,
} from '../middleware/auth.ts';
import { HttpError } from '../middleware/errorHandler.ts';
import { inspectUrlSafely } from '../security/urlInspector.ts';
import { listRecentAuditLogs, recordAuditEvent } from '../services/auditLogService.ts';
import { listUserDetectionFeedback, saveDetectionFeedback } from '../services/feedbackService.ts';
import { runLiveHealthChecks } from '../services/healthService.ts';
import { checkExternalUrlReputation } from '../services/urlReputationService.ts';
import { createContentHash, createSafePreview } from '../utils/sanitizer.ts';
import {
  AssistantChatRequestSchema,
  DetectionFeedbackRequestSchema,
  EmailScanRequestSchema,
  MessageScanRequestSchema,
  SupportedLanguageSchema,
  TranscriptScanRequestSchema,
  UrlScanRequestSchema,
} from '../validators/scanSchemas.ts';

function detectImageMagicBytes(buffer: Buffer): 'image/png' | 'image/jpeg' | null {
  if (buffer.length < 8) return null;
  // PNG signature: 89 50 4E 47 0D 0A 1A 0A
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return 'image/png';
  }
  // JPEG signature: FF D8 FF
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return 'image/jpeg';
  }
  return null;
}

export async function handleMessageScan(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const parsed = MessageScanRequestSchema.parse(req.body);
    const ruleResult = runRuleDetection(parsed.text);
    const mlResult = classifyWithMlModel(parsed.text);

    let embeddedUrlScore: number | null = null;
    let urlIndicators: ScamIndicator[] = [];
    let urlInspection: UrlInspectionDetails | undefined = undefined;
    let externalChecksPerformed = false;
    let externalResults: ExternalCheckResult[] = [
      {
        provider: 'URL Reputation',
        status: 'unavailable',
        detail: 'No external URL lookup triggered for text without valid public URLs.',
      },
    ];
    let flaggedExternally = false;
    let repScore: number | null = null;

    if (ruleResult.extractedUrls.length > 0) {
      const target = ruleResult.extractedUrls[0];
      try {
        const urlCheck = await inspectUrlSafely(target);
        embeddedUrlScore = urlCheck.structuralScore;
        urlIndicators = urlCheck.indicators;
        urlInspection = urlCheck.inspection;
        const rep = await checkExternalUrlReputation(urlCheck.inspection.finalUrl, true);
        externalChecksPerformed = rep.performed;
        externalResults = rep.results;
        flaggedExternally = rep.flaggedMalicious;
        repScore = rep.reputationScore;
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Embedded URL blocked by SSRF policy';
        embeddedUrlScore = 45;
        urlIndicators = [
          {
            name: 'Blocked Embedded URL Target',
            severity: 'high' as const,
            evidence: target.slice(0, 140),
            explanation: msg,
            sourceLayer: 'url_reputation' as const,
          },
        ];
      }
    }

    const geminiResult = await analyzeContentWithGemini({
      inputType: 'message',
      content: parsed.text,
      metadataContext: `Channel context: ${parsed.contextType}. Rule score: ${ruleResult.ruleScore}/100. ML probability: ${(mlResult.scamProbability * 100).toFixed(1)}%. Extracted URLs: ${ruleResult.extractedUrls.join(', ') || 'none'}.`,
      language: parsed.language,
    });

    const result = synthesizeCalibratedRisk({
      inputType: 'message',
      language: parsed.language,
      rawContent: parsed.text,
      ruleScore: ruleResult.ruleScore,
      ruleIndicators: ruleResult.indicators,
      matchedPatternFamilies: ruleResult.matchedPatternFamilies,
      brandImpersonations: ruleResult.brandImpersonations,
      mlResult,
      geminiResult,
      urlStructuralScore: embeddedUrlScore,
      urlIndicators,
      urlInspection,
      reputationScore: repScore,
      externalChecksPerformed,
      externalResults,
      flaggedMaliciousExternally: flaggedExternally,
      sanitizedPreview: createSafePreview(parsed.text, parsed.redactSensitive),
      sanitizedHash: createContentHash(parsed.text),
    });

    res.json(result);
  } catch (err) {
    next(err);
  }
}

export async function handleUrlScan(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const parsed = UrlScanRequestSchema.parse(req.body);
    const urlCheck = await inspectUrlSafely(parsed.url);
    const rep = await checkExternalUrlReputation(urlCheck.inspection.finalUrl, parsed.checkExternalReputation);
    const ruleResult = runRuleDetection(`${parsed.url} ${urlCheck.inspection.finalUrl}`);
    const mlResult = classifyWithMlModel(`${parsed.url} ${urlCheck.inspection.hostname} ${urlCheck.inspection.finalUrl}`);

    const geminiResult = await analyzeContentWithGemini({
      inputType: 'url',
      content: parsed.url,
      metadataContext: [
        `Normalized URL: ${urlCheck.inspection.normalizedUrl}`,
        `Final URL after safe redirects: ${urlCheck.inspection.finalUrl}`,
        `HTTPS enabled: ${urlCheck.inspection.isHttps}`,
        `Lookalike brand match: ${urlCheck.inspection.lookalikeTarget || 'none'}`,
        `Structural score: ${urlCheck.structuralScore}/100`,
        `External reputation results: ${rep.results.map((r) => `${r.provider}=${r.status} (${r.detail})`).join('; ')}`,
      ].join('\n'),
      language: parsed.language,
    });

    const result = synthesizeCalibratedRisk({
      inputType: 'url',
      language: parsed.language,
      rawContent: `${parsed.url} ${urlCheck.inspection.normalizedUrl} ${urlCheck.inspection.finalUrl}`,
      ruleScore: ruleResult.ruleScore,
      ruleIndicators: ruleResult.indicators,
      matchedPatternFamilies: ruleResult.matchedPatternFamilies,
      brandImpersonations: ruleResult.brandImpersonations,
      mlResult,
      geminiResult,
      urlStructuralScore: urlCheck.structuralScore,
      urlIndicators: urlCheck.indicators,
      urlInspection: urlCheck.inspection,
      reputationScore: rep.reputationScore,
      externalChecksPerformed: rep.performed,
      externalResults: rep.results,
      flaggedMaliciousExternally: rep.flaggedMalicious,
      sanitizedPreview: createSafePreview(urlCheck.inspection.normalizedUrl, false, 320),
      sanitizedHash: createContentHash(urlCheck.inspection.normalizedUrl),
    });

    res.json(result);
  } catch (err) {
    next(err);
  }
}

export async function handleEmailScan(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const parsed = EmailScanRequestSchema.parse(req.body);
    const combined = [
      parsed.subject ? `Subject: ${parsed.subject}` : '',
      parsed.senderName ? `From Name: ${parsed.senderName}` : '',
      parsed.senderEmail ? `From Email: ${parsed.senderEmail}` : '',
      parsed.attachmentNames.length ? `Attachments: ${parsed.attachmentNames.join(', ')}` : '',
      parsed.body,
    ]
      .filter(Boolean)
      .join('\n');

    const ruleResult = runRuleDetection(parsed.body, {
      senderEmail: parsed.senderEmail,
      senderName: parsed.senderName,
      subject: parsed.subject,
      attachmentNames: parsed.attachmentNames,
    });
    const mlResult = classifyWithMlModel(combined);

    let embeddedUrlScore: number | null = null;
    let urlIndicators: ScamIndicator[] = [];
    let urlInspection: UrlInspectionDetails | undefined = undefined;
    let externalChecksPerformed = false;
    let externalResults: ExternalCheckResult[] = [
      {
        provider: 'URL Reputation',
        status: 'unavailable',
        detail: 'No external URL lookup run (no public URL extracted from email).',
      },
    ];
    let flaggedExternally = false;
    let repScore: number | null = null;

    if (ruleResult.extractedUrls.length > 0) {
      const target = ruleResult.extractedUrls[0];
      try {
        const urlCheck = await inspectUrlSafely(target);
        embeddedUrlScore = urlCheck.structuralScore;
        urlIndicators = urlCheck.indicators;
        urlInspection = urlCheck.inspection;
        const rep = await checkExternalUrlReputation(urlCheck.inspection.finalUrl, true);
        externalChecksPerformed = rep.performed;
        externalResults = rep.results;
        flaggedExternally = rep.flaggedMalicious;
        repScore = rep.reputationScore;
      } catch (err) {
        embeddedUrlScore = 45;
        urlIndicators = [
          {
            name: 'Blocked Embedded Email Link',
            severity: 'high' as const,
            evidence: target.slice(0, 140),
            explanation: err instanceof Error ? err.message : 'Embedded link blocked by SSRF safety filter.',
            sourceLayer: 'url_reputation' as const,
          },
        ];
      }
    }

    const geminiResult = await analyzeContentWithGemini({
      inputType: 'email',
      content: combined,
      metadataContext: `Rule score: ${ruleResult.ruleScore}/100. ML probability: ${(mlResult.scamProbability * 100).toFixed(1)}%.`,
      language: parsed.language,
    });

    const result = synthesizeCalibratedRisk({
      inputType: 'email',
      language: parsed.language,
      rawContent: combined,
      ruleScore: ruleResult.ruleScore,
      ruleIndicators: ruleResult.indicators,
      matchedPatternFamilies: ruleResult.matchedPatternFamilies,
      brandImpersonations: ruleResult.brandImpersonations,
      mlResult,
      geminiResult,
      urlStructuralScore: embeddedUrlScore,
      urlIndicators,
      urlInspection,
      reputationScore: repScore,
      externalChecksPerformed,
      externalResults,
      flaggedMaliciousExternally: flaggedExternally,
      sanitizedPreview: createSafePreview(`${parsed.subject ? `[${parsed.subject}] ` : ''}${parsed.body}`, parsed.redactSensitive),
      sanitizedHash: createContentHash(combined),
    });

    res.json(result);
  } catch (err) {
    next(err);
  }
}

export async function handleScreenshotScan(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const file = req.file;
    if (!file) {
      throw new HttpError(400, 'Please upload a PNG, JPG, or JPEG screenshot.');
    }

    const verifiedMime = detectImageMagicBytes(file.buffer);
    if (!verifiedMime) {
      throw new HttpError(400, 'Invalid file signature. Only authentic PNG and JPEG images are accepted.');
    }

    const language = SupportedLanguageSchema.parse(req.body?.language || 'en');
    const redactSensitive = String(req.body?.redactSensitive ?? 'true') !== 'false';

    const extractedText = await extractScreenshotTextWithGemini(file.buffer, verifiedMime);
    const ruleResult = runRuleDetection(extractedText);
    const mlResult = classifyWithMlModel(extractedText);

    let embeddedUrlScore: number | null = null;
    let urlIndicators: ScamIndicator[] = [];
    let urlInspection: UrlInspectionDetails | undefined = undefined;
    let externalChecksPerformed = false;
    let externalResults: ExternalCheckResult[] = [
      {
        provider: 'OCR Pipeline',
        status: 'clean',
        detail: `Extracted ${extractedText.length} characters from verified ${verifiedMime} screenshot.`,
      },
    ];
    let flaggedExternally = false;
    let repScore: number | null = null;

    if (ruleResult.extractedUrls.length > 0) {
      const target = ruleResult.extractedUrls[0];
      try {
        const urlCheck = await inspectUrlSafely(target);
        embeddedUrlScore = urlCheck.structuralScore;
        urlIndicators = urlCheck.indicators;
        urlInspection = urlCheck.inspection;
        const rep = await checkExternalUrlReputation(urlCheck.inspection.finalUrl, true);
        externalChecksPerformed = rep.performed;
        externalResults = [...externalResults, ...rep.results];
        flaggedExternally = rep.flaggedMalicious;
        repScore = rep.reputationScore;
      } catch (err) {
        embeddedUrlScore = 45;
        urlIndicators = [
          {
            name: 'Suspicious URL in Screenshot',
            severity: 'high' as const,
            evidence: target.slice(0, 140),
            explanation: err instanceof Error ? err.message : 'Embedded link blocked by SSRF safety filter.',
            sourceLayer: 'ocr' as const,
          },
        ];
      }
    }

    const geminiResult = await analyzeContentWithGemini({
      inputType: 'screenshot',
      content: extractedText,
      metadataContext: `Source: OCR extracted text from uploaded ${verifiedMime} image. Rule score: ${ruleResult.ruleScore}/100.`,
      language,
    });

    const result = synthesizeCalibratedRisk({
      inputType: 'screenshot',
      language,
      rawContent: extractedText,
      ruleScore: ruleResult.ruleScore,
      ruleIndicators: ruleResult.indicators,
      matchedPatternFamilies: ruleResult.matchedPatternFamilies,
      brandImpersonations: ruleResult.brandImpersonations,
      mlResult,
      geminiResult,
      urlStructuralScore: embeddedUrlScore,
      urlIndicators,
      urlInspection,
      reputationScore: repScore,
      externalChecksPerformed,
      externalResults,
      flaggedMaliciousExternally: flaggedExternally,
      extractedText: redactSensitive ? createSafePreview(extractedText, true, 4000) : extractedText,
      sanitizedPreview: createSafePreview(extractedText, redactSensitive),
      sanitizedHash: createContentHash(extractedText),
    });

    res.json(result);
  } catch (err) {
    next(err);
  }
}

export async function handleQrScan(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const file = req.file;
    if (!file) {
      throw new HttpError(400, 'Please upload a PNG, JPG, or JPEG image containing a QR code.');
    }

    const verifiedMime = detectImageMagicBytes(file.buffer);
    if (!verifiedMime) {
      throw new HttpError(400, 'Invalid file signature. Only authentic PNG and JPEG QR images are accepted.');
    }

    const language = SupportedLanguageSchema.parse(req.body?.language || 'en');
    const redactSensitive = String(req.body?.redactSensitive ?? 'true') !== 'false';

    const decodedText = decodeQrFromImageBuffer(file.buffer, verifiedMime);
    if (!decodedText) {
      throw new HttpError(400, 'No readable QR code could be decoded from this PNG/JPEG image. Ensure the QR code is crisp and uncropped.');
    }

    const qrClassified = classifyDecodedQrPayload(decodedText);
    const ruleResult = runRuleDetection(decodedText);
    const mlResult = classifyWithMlModel(decodedText);

    const combinedRuleScore = Math.min(100, ruleResult.ruleScore + qrClassified.qrRuleBoost);
    const combinedIndicators = [...qrClassified.qrIndicators, ...ruleResult.indicators];

    let embeddedUrlScore: number | null = null;
    let urlIndicators: ScamIndicator[] = [];
    let urlInspection: UrlInspectionDetails | undefined = undefined;
    let externalChecksPerformed = false;
    let externalResults: ExternalCheckResult[] = [
      {
        provider: 'Offline QR Decoder',
        status: 'clean',
        detail: `Decoded ${qrClassified.qrDetails.payloadType.toUpperCase()} payload safely without opening destination.`,
      },
    ];
    let flaggedExternally = false;
    let repScore: number | null = null;

    const candidateUrl = qrClassified.extractedUrls[0] || ruleResult.extractedUrls[0];
    if (candidateUrl) {
      try {
        const urlCheck = await inspectUrlSafely(candidateUrl);
        embeddedUrlScore = urlCheck.structuralScore;
        urlIndicators = urlCheck.indicators;
        urlInspection = urlCheck.inspection;
        const rep = await checkExternalUrlReputation(urlCheck.inspection.finalUrl, true);
        externalChecksPerformed = rep.performed;
        externalResults = [...externalResults, ...rep.results];
        flaggedExternally = rep.flaggedMalicious;
        repScore = rep.reputationScore;
      } catch (err) {
        embeddedUrlScore = 50;
        urlIndicators = [
          {
            name: 'Blocked QR Destination URL',
            severity: 'high' as const,
            evidence: candidateUrl.slice(0, 140),
            explanation: err instanceof Error ? err.message : 'Decoded QR link blocked by SSRF safety filter.',
            sourceLayer: 'url_reputation' as const,
          },
        ];
      }
    }

    const geminiResult = await analyzeContentWithGemini({
      inputType: 'qr',
      content: decodedText,
      metadataContext: `Decoded QR payload type: ${qrClassified.qrDetails.payloadType}. Rule score: ${combinedRuleScore}/100.${qrClassified.qrDetails.upiDetails ? ` UPI Payee: ${qrClassified.qrDetails.upiDetails.payeeAddress || 'unknown'}, Amount: ${qrClassified.qrDetails.upiDetails.amount || 'unspecified'}` : ''}`,
      language,
    });

    const result = synthesizeCalibratedRisk({
      inputType: 'qr',
      language,
      rawContent: decodedText,
      ruleScore: combinedRuleScore,
      ruleIndicators: combinedIndicators,
      matchedPatternFamilies: ruleResult.matchedPatternFamilies,
      brandImpersonations: ruleResult.brandImpersonations,
      mlResult,
      geminiResult,
      urlStructuralScore: embeddedUrlScore,
      urlIndicators,
      urlInspection,
      qrDetails: qrClassified.qrDetails,
      reputationScore: repScore,
      externalChecksPerformed,
      externalResults,
      flaggedMaliciousExternally: flaggedExternally,
      extractedText: redactSensitive ? createSafePreview(decodedText, true, 1200) : decodedText,
      sanitizedPreview: createSafePreview(decodedText, redactSensitive, 320),
      sanitizedHash: createContentHash(decodedText),
    });

    res.json(result);
  } catch (err) {
    next(err);
  }
}

export async function handleDocumentScan(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const file = req.file;
    if (!file) {
      throw new HttpError(400, 'Please upload a PDF, PNG, JPEG, or TXT/CSV invoice or document.');
    }

    const verifiedMime = detectDocumentSignature(file.buffer, file.mimetype);
    if (!verifiedMime) {
      throw new HttpError(400, 'Invalid or unsupported file signature. Only authentic PDF, PNG, JPEG, or clean UTF-8 text documents are permitted.');
    }

    const language = SupportedLanguageSchema.parse(req.body?.language || 'en');
    const redactSensitive = String(req.body?.redactSensitive ?? 'true') !== 'false';

    const extracted = await extractDocumentText({
      buffer: file.buffer,
      mimeType: verifiedMime,
      fileName: file.originalname || 'uploaded-document',
    });

    const docForensics = analyzeDocumentForensics(extracted.text, file.originalname || 'uploaded-document');
    const ruleResult = runRuleDetection(extracted.text);
    const mlResult = classifyWithMlModel(extracted.text);

    const combinedRuleScore = Math.min(100, ruleResult.ruleScore + docForensics.forensicScore);
    const combinedIndicators = [...docForensics.indicators, ...ruleResult.indicators];

    let embeddedUrlScore: number | null = null;
    let urlIndicators: ScamIndicator[] = [];
    let urlInspection: UrlInspectionDetails | undefined = undefined;
    let externalChecksPerformed = false;
    let externalResults: ExternalCheckResult[] = [
      {
        provider: 'Document Forensics',
        status: 'clean',
        detail: `Extracted ${extracted.text.length} chars via ${extracted.extractionMethod} (${docForensics.anomalies.length} invoice anomalies).`,
      },
    ];
    let flaggedExternally = false;
    let repScore: number | null = null;

    if (ruleResult.extractedUrls.length > 0) {
      const target = ruleResult.extractedUrls[0];
      try {
        const urlCheck = await inspectUrlSafely(target);
        embeddedUrlScore = urlCheck.structuralScore;
        urlIndicators = urlCheck.indicators;
        urlInspection = urlCheck.inspection;
        const rep = await checkExternalUrlReputation(urlCheck.inspection.finalUrl, true);
        externalChecksPerformed = rep.performed;
        externalResults = [...externalResults, ...rep.results];
        flaggedExternally = rep.flaggedMalicious;
        repScore = rep.reputationScore;
      } catch (err) {
        embeddedUrlScore = 45;
        urlIndicators = [
          {
            name: 'Blocked Document Embedded Link',
            severity: 'high' as const,
            evidence: target.slice(0, 140),
            explanation: err instanceof Error ? err.message : 'Embedded document link blocked by SSRF safety filter.',
            sourceLayer: 'url_reputation' as const,
          },
        ];
      }
    }

    const geminiResult = await analyzeContentWithGemini({
      inputType: 'document',
      content: extracted.text,
      metadataContext: `Document filename: ${file.originalname}. Extraction method: ${extracted.extractionMethod}. Invoice anomalies: ${docForensics.anomalies.join(' | ') || 'none'}. Rule+forensic score: ${combinedRuleScore}/100.`,
      language,
    });

    const result = synthesizeCalibratedRisk({
      inputType: 'document',
      language,
      rawContent: extracted.text,
      ruleScore: combinedRuleScore,
      ruleIndicators: combinedIndicators,
      matchedPatternFamilies: ruleResult.matchedPatternFamilies,
      brandImpersonations: ruleResult.brandImpersonations,
      mlResult,
      geminiResult,
      urlStructuralScore: embeddedUrlScore,
      urlIndicators,
      urlInspection,
      documentDetails: {
        fileName: (file.originalname || 'document').slice(0, 120),
        mimeType: verifiedMime,
        extractionMethod: extracted.extractionMethod,
        extractedLength: extracted.text.length,
        anomalies: docForensics.anomalies,
      },
      reputationScore: repScore,
      externalChecksPerformed,
      externalResults,
      flaggedMaliciousExternally: flaggedExternally,
      extractedText: redactSensitive ? createSafePreview(extracted.text, true, 4000) : extracted.text,
      sanitizedPreview: createSafePreview(extracted.text, redactSensitive),
      sanitizedHash: createContentHash(extracted.text),
    });

    res.json(result);
  } catch (err) {
    next(err);
  }
}

export async function handleTranscriptScan(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const parsed = TranscriptScanRequestSchema.parse(req.body);
    const combined = parsed.callerClaimedRole
      ? `Claimed Caller Role: ${parsed.callerClaimedRole}\n${parsed.transcript}`
      : parsed.transcript;

    const vishing = detectTranscriptVishingSignals(parsed.transcript, parsed.callerClaimedRole);
    const ruleResult = runRuleDetection(combined);
    const mlResult = classifyWithMlModel(combined);

    const combinedRuleScore = Math.min(100, Math.round(ruleResult.ruleScore * 0.7 + vishing.transcriptScore));
    const combinedIndicators = [...vishing.indicators];
    for (const rInd of ruleResult.indicators) {
      if (!combinedIndicators.some((i) => i.name === rInd.name && i.evidence === rInd.evidence)) {
        combinedIndicators.push(rInd);
      }
    }

    let embeddedUrlScore: number | null = null;
    let urlIndicators: ScamIndicator[] = [];
    let urlInspection: UrlInspectionDetails | undefined = undefined;
    let externalChecksPerformed = false;
    let externalResults: ExternalCheckResult[] = [
      {
        provider: 'Transcript Vishing Engine',
        status: 'clean',
        detail: 'Inspected pasted call transcript locally without recording or accessing live phone audio.',
      },
    ];
    let flaggedExternally = false;
    let repScore: number | null = null;

    if (ruleResult.extractedUrls.length > 0) {
      const target = ruleResult.extractedUrls[0];
      try {
        const urlCheck = await inspectUrlSafely(target);
        embeddedUrlScore = urlCheck.structuralScore;
        urlIndicators = urlCheck.indicators;
        urlInspection = urlCheck.inspection;
        const rep = await checkExternalUrlReputation(urlCheck.inspection.finalUrl, true);
        externalChecksPerformed = rep.performed;
        externalResults = [...externalResults, ...rep.results];
        flaggedExternally = rep.flaggedMalicious;
        repScore = rep.reputationScore;
      } catch (err) {
        embeddedUrlScore = 45;
        urlIndicators = [
          {
            name: 'Blocked Transcript URL',
            severity: 'high' as const,
            evidence: target.slice(0, 140),
            explanation: err instanceof Error ? err.message : 'Embedded transcript URL blocked by SSRF filter.',
            sourceLayer: 'url_reputation' as const,
          },
        ];
      }
    }

    const geminiResult = await analyzeContentWithGemini({
      inputType: 'transcript',
      content: combined,
      metadataContext: `Source: User-pasted call/voicemail transcript (no live audio recording). Claimed caller role: ${parsed.callerClaimedRole || 'unspecified'}. Rule+vishing score: ${combinedRuleScore}/100.`,
      language: parsed.language,
    });

    const result = synthesizeCalibratedRisk({
      inputType: 'transcript',
      language: parsed.language,
      rawContent: combined,
      ruleScore: combinedRuleScore,
      ruleIndicators: combinedIndicators,
      matchedPatternFamilies: ruleResult.matchedPatternFamilies,
      brandImpersonations: ruleResult.brandImpersonations,
      mlResult,
      geminiResult,
      urlStructuralScore: embeddedUrlScore,
      urlIndicators,
      urlInspection,
      reputationScore: repScore,
      externalChecksPerformed,
      externalResults,
      flaggedMaliciousExternally: flaggedExternally,
      sanitizedPreview: createSafePreview(combined, parsed.redactSensitive),
      sanitizedHash: createContentHash(combined),
    });

    res.json(result);
  } catch (err) {
    next(err);
  }
}

export async function handleAssistantChat(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const parsed = AssistantChatRequestSchema.parse(req.body);
    const reply = await generateSafetyAssistantReply({
      message: parsed.message,
      history: parsed.history,
      language: parsed.language,
      region: parsed.region,
      attachedScanSummary: parsed.attachedScanSummary,
    });
    res.json({ reply, language: parsed.language });
  } catch (err) {
    next(err);
  }
}

export async function handleListScans(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
  try {
    if (isDemoModeEnabled() && req.idToken === DEMO_OFFLINE_TOKEN) {
      res.json({ scans: [] });
      return;
    }
    const scans = await listUserScansViaRest(req.idToken!, req.user!.uid);
    res.json({ scans });
  } catch (err) {
    next(err);
  }
}

export async function handleGetScan(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
  try {
    const id = String(req.params.id || '');
    if (!/^[a-zA-Z0-9_-]{1,128}$/.test(id)) {
      throw new HttpError(400, 'Invalid scan ID format.');
    }
    if (isDemoModeEnabled() && req.idToken === DEMO_OFFLINE_TOKEN) {
      throw new HttpError(404, 'Scan record not found.');
    }
    const scan = await getUserScanByIdViaRest(req.idToken!, id);
    if (!scan) {
      throw new HttpError(404, 'Scan record not found.');
    }
    res.json({ scan });
  } catch (err) {
    next(err);
  }
}

export async function handleDeleteScan(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
  try {
    const id = String(req.params.id || '');
    if (!/^[a-zA-Z0-9_-]{1,128}$/.test(id)) {
      throw new HttpError(400, 'Invalid scan ID format.');
    }
    if (isDemoModeEnabled() && req.idToken === DEMO_OFFLINE_TOKEN) {
      res.json({ deleted: true, id });
      return;
    }
    const deleted = await deleteUserScanViaRest(req.idToken!, id);
    if (!deleted) {
      throw new HttpError(404, 'Scan record not found or already deleted.');
    }
    res.json({ deleted: true, id });
  } catch (err) {
    next(err);
  }
}

export async function handleDashboardStats(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
  try {
    const scans =
      isDemoModeEnabled() && req.idToken === DEMO_OFFLINE_TOKEN
        ? []
        : await listUserScansViaRest(req.idToken!, req.user!.uid);
    const totalScans = scans.length;
    const highRiskCount = scans.filter((s) => s.riskLevel === 'high' || s.riskLevel === 'critical').length;
    const avgRiskScore =
      totalScans > 0 ? Math.round(scans.reduce((acc, s) => acc + (Number(s.riskScore) || 0), 0) / totalScans) : 0;

    const riskDistribution = {
      low: scans.filter((s) => s.riskLevel === 'low').length,
      medium: scans.filter((s) => s.riskLevel === 'medium').length,
      high: scans.filter((s) => s.riskLevel === 'high').length,
      critical: scans.filter((s) => s.riskLevel === 'critical').length,
    };

    res.json({
      totalScans,
      highRiskCount,
      avgRiskScore,
      riskDistribution,
      recentScans: scans.slice(0, 6),
    });
  } catch (err) {
    next(err);
  }
}

export async function handleThreatIntelligence(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
  try {
    const scans =
      isDemoModeEnabled() && req.idToken === DEMO_OFFLINE_TOKEN
        ? []
        : await listUserScansViaRest(req.idToken!, req.user!.uid);

    const categoryMap = new Map<string, number>();
    const typeMap = new Map<string, number>();
    const weeklyMap = new Map<string, { date: string; total: number; highRisk: number }>();

    for (const s of scans) {
      const cat = s.scamCategory || 'Uncategorized';
      categoryMap.set(cat, (categoryMap.get(cat) ?? 0) + 1);
      typeMap.set(s.inputType, (typeMap.get(s.inputType) ?? 0) + 1);

      const dateKey = (s.createdAt || '').slice(0, 10) || new Date().toISOString().slice(0, 10);
      const existing = weeklyMap.get(dateKey) || { date: dateKey, total: 0, highRisk: 0 };
      existing.total += 1;
      if (s.riskLevel === 'high' || s.riskLevel === 'critical') existing.highRisk += 1;
      weeklyMap.set(dateKey, existing);
    }

    const mlEvaluation = evaluateClassifier();

    res.json({
      totalScans: scans.length,
      highRiskDetections: scans.filter((s) => s.riskLevel === 'high' || s.riskLevel === 'critical').length,
      categoryDistribution: Array.from(categoryMap.entries())
        .map(([category, count]) => ({ category, count }))
        .sort((a, b) => b.count - a.count),
      inputTypeDistribution: Array.from(typeMap.entries()).map(([inputType, count]) => ({ inputType, count })),
      weeklyTrends: Array.from(weeklyMap.values()).sort((a, b) => a.date.localeCompare(b.date)).slice(-14),
      mlEvaluation,
    });
  } catch (err) {
    next(err);
  }
}

export function handleMlEvaluation(_req: Request, res: Response): void {
  res.json(evaluateClassifier());
}

export function handleAuthSession(req: AuthenticatedRequest, res: Response): void {
  const isDeveloper = isDeveloperToken(req.user, req.idToken);
  const payload: AuthSessionResponse = {
    uid: req.user?.uid || '',
    email: req.user?.email || null,
    isDeveloper,
    role: isDeveloper ? 'developer' : 'user',
  };
  res.json(payload);
}

export async function handleHealth(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const refresh = req.query.refresh === 'true';
    const health = await runLiveHealthChecks({ refresh });
    if (refresh || health.services.some((s) => s.status === 'unavailable')) {
      const degraded = health.services.filter((s) => s.status === 'unavailable').map((s) => s.name);
      if (degraded.length > 0) {
        recordAuditEvent({
          eventType: 'health_probe',
          severity: 'warning',
          route: req.originalUrl,
          statusCode: 200,
          detail: `Live health probe reported unavailable services: ${degraded.join(', ')}`,
        });
      }
    }
    res.json(health);
  } catch (err) {
    next(err);
  }
}

function readTestDiagnosticsReport(): TestCoverageDashboardResponse {
  const reportPath = path.resolve(process.cwd(), 'docs/test-results.json');
  if (!fs.existsSync(reportPath)) {
    return {
      available: false,
      generatedAt: null,
      totalSuites: 0,
      totalTests: 0,
      passedTests: 0,
      failedTests: 0,
      skippedTests: 0,
      suites: [],
      notes: ['No automated Vitest JSON report found yet. Run npm run test:report to populate live suite telemetry.'],
    };
  }

  const raw = JSON.parse(fs.readFileSync(reportPath, 'utf8')) as {
    startTime?: number;
    numTotalTests?: number;
    numPassedTests?: number;
    numFailedTests?: number;
    numPendingTests?: number;
    testResults?: Array<{
      name?: string;
      status?: string;
      startTime?: number;
      endTime?: number;
      assertionResults?: Array<{ status?: string }>;
    }>;
  };

  const suites: TestSuiteFileSummary[] = (raw.testResults || []).map((suite) => {
    const assertions = suite.assertionResults || [];
    const passed = assertions.filter((a) => a.status === 'passed').length;
    const failed = assertions.filter((a) => a.status === 'failed').length;
    const skipped = assertions.filter((a) => a.status === 'pending' || a.status === 'skipped').length;
    const relFile = suite.name ? path.relative(process.cwd(), suite.name) : 'unknown';
    const durationMs =
      typeof suite.endTime === 'number' && typeof suite.startTime === 'number'
        ? Math.max(0, Math.round(suite.endTime - suite.startTime))
        : 0;
    return {
      file: relFile,
      status: failed > 0 || suite.status === 'failed' ? 'failed' : 'passed',
      passed,
      failed,
      skipped,
      durationMs,
    };
  });

  return {
    available: true,
    generatedAt: raw.startTime ? new Date(raw.startTime).toISOString() : new Date().toISOString(),
    totalSuites: suites.length,
    totalTests: raw.numTotalTests ?? suites.reduce((acc, s) => acc + s.passed + s.failed + s.skipped, 0),
    passedTests: raw.numPassedTests ?? suites.reduce((acc, s) => acc + s.passed, 0),
    failedTests: raw.numFailedTests ?? suites.reduce((acc, s) => acc + s.failed, 0),
    skippedTests: raw.numPendingTests ?? suites.reduce((acc, s) => acc + s.skipped, 0),
    suites,
    notes: [
      'Metrics above are loaded directly from the latest automated Vitest run output (docs/test-results.json).',
    ],
  };
}

export function handleTestDiagnostics(_req: Request, res: Response): void {
  try {
    res.json(readTestDiagnosticsReport());
  } catch {
    res.status(500).json({ error: 'Unable to parse automated test diagnostics report.' });
  }
}

export function handleGetAuditLogs(req: AuthenticatedRequest, res: Response): void {
  const limitParam = Number(req.query.limit || 50);
  const limit = Number.isFinite(limitParam) ? Math.min(Math.max(1, limitParam), 200) : 50;
  res.json({ logs: listRecentAuditLogs(limit) });
}

export async function handleDeveloperOverview(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const health = await runLiveHealthChecks({ refresh: req.query.refresh === 'true' });
    const mlEvaluation = evaluateClassifier();
    const testDiagnostics = readTestDiagnosticsReport();
    const recentAuditLogs = listRecentAuditLogs(50);
    res.json({
      health,
      mlEvaluation,
      testDiagnostics,
      recentAuditLogs,
    });
  } catch (err) {
    next(err);
  }
}

export function handleSubmitFeedback(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  try {
    const parsed = DetectionFeedbackRequestSchema.parse(req.body);
    const feedback = saveDetectionFeedback({
      userId: req.user!.uid,
      scanHash: parsed.scanHash,
      inputType: parsed.inputType,
      reportedRiskLevel: parsed.reportedRiskLevel,
      expectedVerdict: parsed.expectedVerdict,
      notes: parsed.notes,
      samplePreview: parsed.samplePreview,
    });
    recordAuditEvent({
      eventType: 'feedback_submitted',
      severity: 'info',
      route: req.originalUrl,
      statusCode: 201,
      actorUid: req.user!.uid,
      actorEmail: req.user!.email,
      detail: `Submitted ${parsed.expectedVerdict} feedback for ${parsed.inputType} scan.`,
    });
    res.status(201).json({ feedback });
  } catch (err) {
    next(err);
  }
}

export function handleListFeedback(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  try {
    const feedback = listUserDetectionFeedback(req.user!.uid);
    res.json({ feedback });
  } catch (err) {
    next(err);
  }
}
