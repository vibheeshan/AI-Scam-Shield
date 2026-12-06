import { jsPDF } from 'jspdf';
import type { PersistedScanRecord, ScamAnalysisResponse } from '../types/scam';

export interface PdfExportMetadata {
  fileName: string;
  byteSize: number;
}

interface ShareablePdfInput {
  inputType: string;
  scamCategory: string;
  riskScore: number;
  riskLevel: string;
  confidence: number;
  evidenceStrength: string;
  summary: string;
  sanitizedPreview: string;
  sanitizedHash: string;
  whatDetected: string;
  whySuspicious: string;
  concerningParts: string;
  potentialRisk: string;
  nextSteps: string;
  indicators: Array<{ name: string; severity: string; evidence: string; explanation: string; sourceLayer: string }>;
  recommendedActions: string[];
  disclaimer: string;
  timestampIso: string;
  savedScanId?: string | null;
}

function buildShareablePdfDocument(input: ShareablePdfInput): { doc: jsPDF; fileName: string; byteSize: number } {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const margin = 15;
  const maxTextWidth = pageWidth - margin * 2;
  let y = 18;

  const ensureSpace = (neededMm: number) => {
    if (y + neededMm > 278) {
      doc.addPage();
      y = 18;
    }
  };

  const writeWrapped = (text: string, fontSize = 9.5, lineHeight = 4.6, color: [number, number, number] = [40, 48, 62]) => {
    doc.setFontSize(fontSize);
    doc.setTextColor(color[0], color[1], color[2]);
    const lines = doc.splitTextToSize(text || 'N/A', maxTextWidth) as string[];
    for (const line of lines) {
      ensureSpace(lineHeight + 2);
      doc.text(line, margin, y);
      y += lineHeight;
    }
  };

  const writeHeading = (title: string) => {
    ensureSpace(12);
    y += 3;
    doc.setFontSize(11);
    doc.setFont('helvetica', 'bold');
    doc.setTextColor(12, 74, 110);
    doc.text(title, margin, y);
    y += 5;
    doc.setFont('helvetica', 'normal');
  };

  // Header Banner
  doc.setFillColor(11, 18, 34);
  doc.rect(0, 0, pageWidth, 26, 'F');
  doc.setFontSize(15);
  doc.setFont('helvetica', 'bold');
  doc.setTextColor(34, 211, 238);
  doc.text('AI SCAM SHIELD — SECURITY ANALYSIS REPORT', margin, 12);
  doc.setFontSize(8.5);
  doc.setFont('helvetica', 'normal');
  doc.setTextColor(203, 213, 225);
  doc.text(`Detect. Explain. Prevent.  |  Generated: ${input.timestampIso}`, margin, 19);
  if (input.savedScanId) {
    doc.text(`Ref: ${input.savedScanId.slice(0, 24)}`, pageWidth - margin - 45, 19);
  }

  y = 35;

  // Risk & Confidence Summary Box
  doc.setDrawColor(203, 213, 225);
  doc.setFillColor(248, 250, 252);
  doc.roundedRect(margin, y - 4, maxTextWidth, 22, 2, 2, 'FD');

  doc.setFontSize(12);
  doc.setFont('helvetica', 'bold');
  doc.setTextColor(15, 23, 42);
  doc.text(
    `Risk Score: ${input.riskScore}/100 (${input.riskLevel.toUpperCase()})  ·  ${input.scamCategory}`,
    margin + 4,
    y + 3
  );
  doc.setFontSize(9);
  doc.setFont('helvetica', 'normal');
  doc.setTextColor(71, 85, 105);
  doc.text(
    `Channel: ${input.inputType.toUpperCase()}  |  Confidence: ${Math.round(input.confidence * 100)}% (${input.evidenceStrength} evidence)  |  Hash: ${input.sanitizedHash.slice(0, 16)}`,
    margin + 4,
    y + 11
  );
  y += 24;

  writeHeading('1. Executive Summary');
  writeWrapped(input.summary);

  writeHeading('2. Privacy-Redacted Content Excerpt');
  writeWrapped(input.sanitizedPreview.slice(0, 480), 9, 4.4, [51, 65, 85]);

  writeHeading('3. Explainable AI 5-Part Assessment');
  writeWrapped(`What was detected: ${input.whatDetected}`);
  writeWrapped(`Why it looks suspicious: ${input.whySuspicious}`);
  writeWrapped(`Concerning phrases: ${input.concerningParts}`);
  writeWrapped(`Potential risk: ${input.potentialRisk}`);
  writeWrapped(`Recommended next steps: ${input.nextSteps}`);

  writeHeading(`4. Verified Indicators (${input.indicators.length})`);
  if (input.indicators.length === 0) {
    writeWrapped('No explicit scam indicators matched across deterministic or semantic layers.');
  } else {
    input.indicators.slice(0, 10).forEach((ind, idx) => {
      writeWrapped(
        `${idx + 1}. [${ind.severity.toUpperCase()} · ${ind.sourceLayer}] ${ind.name} — Evidence: "${ind.evidence}"`,
        9.2,
        4.5,
        [15, 23, 42]
      );
      writeWrapped(`   ${ind.explanation}`, 8.8, 4.2, [71, 85, 105]);
    });
  }

  writeHeading(`5. Personal Safety Action Plan (${input.recommendedActions.length})`);
  input.recommendedActions.slice(0, 8).forEach((act, idx) => {
    writeWrapped(`[ ] ${idx + 1}. ${act}`);
  });

  writeHeading('6. Safety Notice & Limitations');
  writeWrapped(
    `${input.disclaimer} This shareable report omits account identifiers and email addresses for privacy. Automated analysis cannot replace official bank or law-enforcement verification (India Helpline: 1930 / cybercrime.gov.in).`,
    8.5,
    4.1,
    [100, 116, 139]
  );

  const safeDate = input.timestampIso.slice(0, 10);
  const fileName = `ai-scam-shield-${input.inputType}-${safeDate}.pdf`;
  const arrayBuf = doc.output('arraybuffer');
  return { doc, fileName, byteSize: arrayBuf.byteLength };
}

export function generateScanPdfReport(
  result: ScamAnalysisResponse,
  options?: { savedScanId?: string | null; skipDownload?: boolean }
): PdfExportMetadata {
  const { doc, fileName, byteSize } = buildShareablePdfDocument({
    inputType: result.inputType,
    scamCategory: result.scamCategory,
    riskScore: result.riskScore,
    riskLevel: result.riskLevel,
    confidence: result.confidence,
    evidenceStrength: result.evidenceStrength,
    summary: result.summary,
    sanitizedPreview: result.sanitizedPreview,
    sanitizedHash: result.sanitizedHash,
    whatDetected: result.explainableBreakdown.whatDetected,
    whySuspicious: result.explainableBreakdown.whySuspicious,
    concerningParts: result.explainableBreakdown.concerningParts,
    potentialRisk: result.explainableBreakdown.potentialRisk,
    nextSteps: result.explainableBreakdown.nextSteps,
    indicators: result.indicators,
    recommendedActions: result.recommendedActions,
    disclaimer: result.disclaimer,
    timestampIso: new Date().toISOString(),
    savedScanId: options?.savedScanId,
  });

  if (!options?.skipDownload && typeof window !== 'undefined') {
    doc.save(fileName);
  }
  return { fileName, byteSize };
}

export function generatePersistedScanPdfReport(
  record: PersistedScanRecord,
  options?: { skipDownload?: boolean }
): PdfExportMetadata {
  const { doc, fileName, byteSize } = buildShareablePdfDocument({
    inputType: record.inputType,
    scamCategory: record.scamCategory,
    riskScore: record.riskScore,
    riskLevel: record.riskLevel,
    confidence: record.confidence,
    evidenceStrength: record.evidenceStrength,
    summary: record.summary,
    sanitizedPreview: record.inputPreview,
    sanitizedHash: record.sanitizedHash,
    whatDetected: record.explanationWhat,
    whySuspicious: record.explanationWhy,
    concerningParts: record.explanationConcern,
    potentialRisk: record.explanationRisk,
    nextSteps: record.explanationNext,
    indicators: record.indicators || [],
    recommendedActions: (record.recommendations || []).map((r) => r.actionText),
    disclaimer: 'Automated analysis assists personal risk awareness and does not replace official verification.',
    timestampIso: record.createdAt || new Date().toISOString(),
    savedScanId: record.id,
  });

  if (!options?.skipDownload && typeof window !== 'undefined') {
    doc.save(fileName);
  }
  return { fileName, byteSize };
}
